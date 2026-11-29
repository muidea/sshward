use bastion_core::config::CompiledCommandRule;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterVerdict {
    Pass(Vec<u8>),
    Blocked {
        rule_name: String,
        command: String,
        forward_prefix: Vec<u8>,
    },
}

/// 实时指令防误操作护栏状态机（含 Alternate Screen TUI 自动旁路）
#[derive(Default)]
pub struct CommandFilter {
    line_buf: String,
    in_escape: bool,
    tui_bypass: bool,
    out_tail: Vec<u8>,
    in_utf8_pending: Vec<u8>,
}

impl CommandFilter {
    pub fn is_tui_bypass(&self) -> bool {
        self.tui_bypass
    }

    fn decode_input_utf8(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() && self.in_utf8_pending.is_empty() {
            return String::new();
        }
        let mut buf = Vec::with_capacity(self.in_utf8_pending.len() + chunk.len());
        buf.extend_from_slice(&self.in_utf8_pending);
        buf.extend_from_slice(chunk);
        self.in_utf8_pending.clear();

        let mut out = String::new();
        let mut rest = buf.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        out.push_str(std::str::from_utf8(&rest[..valid_up_to]).unwrap());
                    }
                    match err.error_len() {
                        None => {
                            self.in_utf8_pending.extend_from_slice(&rest[valid_up_to..]);
                            break;
                        }
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            rest = &rest[valid_up_to + bad_len..];
                        }
                    }
                }
            }
        }
        out
    }

    /// 监听远端 PTY 输出流中的 Alternate Screen 切换序列，保护 vim/htop/tmux 等 TUI
    pub fn observe_output(&mut self, output: &[u8]) {
        let mut window = Vec::with_capacity(self.out_tail.len() + output.len());
        window.extend_from_slice(&self.out_tail);
        window.extend_from_slice(output);

        if contains_subseq(&window, b"\x1b[?1049h") || contains_subseq(&window, b"\x1b[?47h") {
            self.tui_bypass = true;
            self.line_buf.clear();
        }
        if contains_subseq(&window, b"\x1b[?1049l") || contains_subseq(&window, b"\x1b[?47l") {
            self.tui_bypass = false;
            self.line_buf.clear();
        }

        const TAIL_KEEP: usize = 16;
        self.out_tail.clear();
        if window.len() > TAIL_KEEP {
            self.out_tail
                .extend_from_slice(&window[window.len() - TAIL_KEEP..]);
        } else {
            self.out_tail.extend_from_slice(&window);
        }
    }

    /// 处理前端按键 / 粘贴字节流
    pub fn process_input(&mut self, raw: &[u8], rules: &[CompiledCommandRule]) -> FilterVerdict {
        if self.tui_bypass {
            return FilterVerdict::Pass(raw.to_vec());
        }

        // 剥离 Bracketed Paste 包裹序列，并用流式 UTF-8 解码避免跨帧多字节字符损坏
        let stripped = strip_bracketed_paste(raw);
        let text = self.decode_input_utf8(&stripped);
        let mut forward = Vec::with_capacity(stripped.len());

        for ch in text.chars() {
            if self.in_escape {
                let mut tmp = [0u8; 4];
                let s = ch.encode_utf8(&mut tmp);
                forward.extend_from_slice(s.as_bytes());
                if ch.is_ascii_alphabetic() || ch == '~' {
                    self.in_escape = false;
                }
                continue;
            }

            if ch == '\x1b' {
                self.in_escape = true;
                forward.push(0x1b);
                continue;
            }

            match ch {
                '\x7f' | '\x08' => {
                    self.line_buf.pop();
                    forward.push(ch as u8);
                }
                '\x03' | '\x15' => {
                    self.line_buf.clear();
                    forward.push(ch as u8);
                }
                '\r' | '\n' => {
                    if let Some((rule_name, cmd)) = match_command_rules(&self.line_buf, rules) {
                        self.line_buf.clear();
                        // 命中阻断：发送 Ctrl+C (\x03) 丢弃当前未执行输入行并阻断后续粘贴内容
                        forward.push(0x03);
                        return FilterVerdict::Blocked {
                            rule_name,
                            command: cmd,
                            forward_prefix: forward,
                        };
                    }
                    self.line_buf.clear();
                    forward.push(ch as u8);
                }
                c if !c.is_control() => {
                    self.line_buf.push(c);
                    let mut tmp = [0u8; 4];
                    let s = c.encode_utf8(&mut tmp);
                    forward.extend_from_slice(s.as_bytes());
                }
                c => {
                    let mut tmp = [0u8; 4];
                    let s = c.encode_utf8(&mut tmp);
                    forward.extend_from_slice(s.as_bytes());
                }
            }
        }

        FilterVerdict::Pass(forward)
    }
}

fn match_command_rules(line: &str, rules: &[CompiledCommandRule]) -> Option<(String, String)> {
    // 若包含 fork bomb 等整体特征，先对整行做一次匹配
    let whole_trimmed = normalize_ws(line);
    if whole_trimmed.is_empty() {
        return None;
    }
    for r in rules {
        if r.action == "block" && r.regex.is_match(&whole_trimmed) {
            return Some((r.name.clone(), whole_trimmed));
        }
    }

    // 拆分复合命令并分别匹配
    for part in split_subcommands(&whole_trimmed) {
        let sub = normalize_ws(part);
        if sub.is_empty() {
            continue;
        }
        for r in rules {
            if r.action == "block" && r.regex.is_match(&sub) {
                return Some((r.name.clone(), sub));
            }
        }
    }
    None
}

fn split_subcommands(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b';' || bytes[i] == b'|' {
            parts.push(&line[start..i]);
            if i + 1 < bytes.len() && bytes[i] == b'|' && bytes[i + 1] == b'|' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if i + 1 < bytes.len() && bytes[i] == b'&' && bytes[i + 1] == b'&' {
            parts.push(&line[start..i]);
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    if start <= line.len() {
        parts.push(&line[start..]);
    }
    parts
}

fn normalize_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_bracketed_paste(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(b"\x1b[200~") || raw[i..].starts_with(b"\x1b[201~") {
            i += 6;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn contains_subseq(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastion_core::config::{CommandRule, compile_rules};

    #[test]
    fn command_filter_blocks_and_bypasses_tui() {
        let rules = compile_rules(&[CommandRule {
            name: "block-root-rm".into(),
            pattern: r#"^(sudo\s+)?rm\s+.*(-[a-zA-Z]*[rf]|--recursive|--force).*\s+(/(\s|$)|/\*)"#
                .into(),
            action: "block".into(),
        }])
        .unwrap();

        let mut filter = CommandFilter::default();
        assert!(matches!(
            filter.process_input(b"ls -la\r", &rules),
            FilterVerdict::Pass(_)
        ));

        // 逐字输入 + 退格修正后仍能精确拦截
        let _ = filter.process_input(b"rm -rf /tmp", &rules);
        let _ = filter.process_input(b"\x7f\x7f\x7f\x7f", &rules); // 删掉 /tmp -> "rm -rf "
        let verdict = filter.process_input(b"/\r", &rules);
        match verdict {
            FilterVerdict::Blocked {
                rule_name,
                forward_prefix,
                ..
            } => {
                assert_eq!(rule_name, "block-root-rm");
                assert_eq!(forward_prefix.last().copied(), Some(0x03));
            }
            _ => panic!("expected blocked"),
        }

        // 进入 Alternate Screen (vim) 后自动旁路
        filter.observe_output(b"\x1b[?1049h");
        assert!(filter.is_tui_bypass());
        assert!(matches!(
            filter.process_input(b"rm -rf /\r", &rules),
            FilterVerdict::Pass(_)
        ));
        filter.observe_output(b"\x1b[?1049l");
        assert!(!filter.is_tui_bypass());
    }

    #[test]
    fn command_filter_handles_split_utf8_input() {
        let mut filter = CommandFilter::default();
        let bytes = "echo 你好\r".as_bytes();
        let split = "echo ".len() + 2; // 在中文字符第2字节处切分
        let p1 = match filter.process_input(&bytes[..split], &[]) {
            FilterVerdict::Pass(b) => b,
            _ => panic!("unexpected block"),
        };
        let p2 = match filter.process_input(&bytes[split..], &[]) {
            FilterVerdict::Pass(b) => b,
            _ => panic!("unexpected block"),
        };
        let mut combined = p1;
        combined.extend_from_slice(&p2);
        assert_eq!(String::from_utf8(combined).unwrap(), "echo 你好\r");
    }
}
