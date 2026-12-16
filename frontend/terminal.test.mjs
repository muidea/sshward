import test from "node:test";
import assert from "node:assert/strict";
import {
  MiniTerminalBuffer,
  advanceCastReplay,
  applyTerminalConnectFailure,
  applyTerminalSocketClose,
  applyTerminalSocketError,
  beginTerminalConnect,
  cancelOrDisconnectTerminal,
  charDisplayWidth,
  detectNonShellReplPrompt,
  detectSensitivePrompt,
  detachTerminalSocket,
  extractCommandFromPromptRow,
  getCommandSuggestions,
  isMaskedEchoChunk,
  isNormalShellPrompt,
  isSensitiveCommandLine,
  renderCastFrameHtml,
  shouldOpenAssetTriggerConnect,
  shouldReconnectTerminalOnInput,
  shouldReconnectTerminalOnKeydown,
  shouldStartTerminalConnect,
  stripAnsiForEcho,
  writeTerminalFatalNotice,
} from "./src/terminal.js";

test("detectSensitivePrompt identifies password, passphrase, and MFA/OTP prompts", () => {
  const passwordPrompts = [
    "[sudo] password for ops: ",
    "ops@10.0.0.5's password: ",
    "Password: ",
    "Enter password: ",
    "Password for user postgres: ",
    "New password:",
    "Retype new password:",
    "Enter passphrase for key '/home/ops/.ssh/id_ed25519': ",
    "请输入密码：",
    "请输入密码（不会显示）：",
    "登录密码[回车确认]:",
    "口令：",
  ];
  for (const p of passwordPrompts) {
    const res = detectSensitivePrompt(p);
    assert.equal(res.sensitive, true, `expected sensitive for: ${p}`);
    assert.equal(res.kind, "password");
  }

  const mfaPrompts = [
    "Token (will be hidden): ",
    "Verification code: ",
    "Enter OTP: ",
    "Duo passcode or option (1-3): ",
    "[MFA auth]: ",
    "短信验证码：",
    "验证码(6位)：",
    "动态码：",
    "请输入MFA码：",
  ];
  for (const p of mfaPrompts) {
    const res = detectSensitivePrompt(p);
    assert.equal(res.sensitive, true, `expected sensitive MFA for: ${p}`);
    assert.equal(res.kind, "mfa");
  }

  // Wrapped 2-line prompt
  const wrapped = detectSensitivePrompt({
    prevRowText: "Enter 6-digit Google Authenticator",
    cursorPrefixText: "code:",
    cursorRowText: "code:",
  });
  assert.equal(wrapped.sensitive, true);
  assert.equal(wrapped.kind, "mfa");
});

test("detectSensitivePrompt avoids false positives on normal shell and REPL prompts", () => {
  const safePrompts = [
    "root@host:/etc/password# ",
    "user@box:~/secret$ ",
    "ops@prod:~/tokens% ",
    "postgres=# ",
    "mysql> ",
    "MariaDB [password]> ",
    "127.0.0.1:6379> ",
    "Opt> ",
    "root@host:~# echo password",
  ];
  for (const p of safePrompts) {
    const res = detectSensitivePrompt(p);
    assert.equal(res.sensitive, false, `expected non-sensitive for: ${p}`);
  }
});

test("detectNonShellReplPrompt matches DB, middleware, and bastion interactive menus", () => {
  const replPrompts = [
    "mysql> ",
    "MariaDB [prod]> ",
    "postgres=# ",
    "mydb=> ",
    "127.0.0.1:6379> ",
    "127.0.0.1:6379[2]> ",
    "not connected> ",
    "Opt> ",
    ">>> ",
  ];
  for (const p of replPrompts) {
    assert.equal(detectNonShellReplPrompt(p), true, `expected REPL prompt for: ${p}`);
  }

  const shellPrompts = [
    "root@host:~# ",
    "ops@web:~/app$ ",
    "[sudo] password for ops: ",
  ];
  for (const p of shellPrompts) {
    assert.equal(detectNonShellReplPrompt(p), false, `expected non-REPL for: ${p}`);
  }
});

test("isSensitiveCommandLine catches inline secrets while allowing interactive prompts", () => {
  const sensitiveLines = [
    "AUTH mySecretPass",
    "redis-cli -h 10.0.0.2 -a mypass",
    "mysql -u root -pSecret123",
    "sshpass -p 'hunter2' ssh ops@10.0.0.5",
    "export API_TOKEN=tok_live_12345",
    "PGPASSWORD=secret psql -U postgres",
    "curl -u admin:supersecret https://api.example.com",
    "psql postgresql://user:pass123@db.internal:5432/app",
    "ALTER USER root IDENTIFIED BY 'newpass';",
    "passwd ops",
    "docker login -u admin -p mypass registry.local",
    "vault login hvs.CAESIJ12345",
    "echo mypass | sudo -S systemctl restart nginx",
    "echo mypass | docker login -u admin --password-stdin",
  ];
  for (const line of sensitiveLines) {
    assert.equal(isSensitiveCommandLine(line), true, `expected sensitive line: ${line}`);
  }

  const safeLines = [
    "mysql -u root -p",
    "cat /etc/passwd",
    "ls -la /var/log",
    "docker ps -a",
    "psql -h 127.0.0.1 -U postgres",
  ];
  for (const line of safeLines) {
    assert.equal(isSensitiveCommandLine(line), false, `expected safe line: ${line}`);
  }
});

test("getCommandSuggestions respects minLength, prefix-only auto mode, and secret filtering", () => {
  const history = [
    "docker compose up -d",
    "export SECRET_KEY=should_not_appear",
    "mysql -u root -pInlinePass",
    "kubectl get pods -n prod",
  ];

  // 1 char does not trigger in default auto mode (minLength=2)
  assert.deepEqual(getCommandSuggestions("d", history, 6), []);

  // 2 chars triggers strict prefix match only (no substring noise)
  const autoMatches = getCommandSuggestions("up", history, 6);
  assert.ok(autoMatches.every((m) => m.cmd.toLowerCase().startsWith("up")));
  assert.ok(!autoMatches.some((m) => m.cmd === "docker compose up -d"));

  // Manual mode allows substring and minLength=1
  const manualMatches = getCommandSuggestions("up", history, 6, {
    minLength: 1,
    allowSubstring: true,
    includeCatalog: false,
  });
  assert.equal(manualMatches[0].cmd, "docker compose up -d");

  // Secrets in history or current line never appear
  assert.deepEqual(getCommandSuggestions("export SECRET_KEY=a", history, 6), []);
  const noSecretHistory = getCommandSuggestions("export", history, 6);
  assert.ok(!noSecretHistory.some((m) => m.cmd.includes("SECRET_KEY")));
  const noMysqlSecret = getCommandSuggestions("mysql", history, 6);
  assert.ok(!noMysqlSecret.some((m) => m.cmd.includes("InlinePass")));
});

test("MiniTerminalBuffer tracks dirty rows, scrollback delta, and prompt context", () => {
  const buf = new MiniTerminalBuffer(40, 8);
  assert.equal(buf.fullRenderNeeded, true);
  buf.dirtyRows.clear();
  buf.fullRenderNeeded = false;

  buf.feed("ops@prod:~$ ");
  assert.equal(buf.dirtyRows.has(0), true);
  const ctx1 = buf.getRecentPromptContext();
  assert.equal(ctx1.cursorPrefixText, "ops@prod:~$");

  buf.feed("\r\n[sudo] password for ops: ");
  const ctx2 = buf.getRecentPromptContext();
  assert.equal(ctx2.cursorPrefixText, "[sudo] password for ops:");
  assert.equal(detectSensitivePrompt(ctx2).sensitive, true);

  // Trigger scrollback
  for (let i = 0; i < 10; i += 1) {
    buf.feed(`\r\nline ${i}`);
  }
  assert.ok(buf.scrollback.length > 0);
  assert.ok(buf.pendingScrollback.length > 0);
  const html = buf.renderHtml({ focused: true, ghostSuffix: "" });
  assert.ok(html.includes("term-cursor focused"));

  // Once fullRenderNeeded is true, scrollUp must not accumulate pendingScrollback HTML
  buf.fullRenderNeeded = true;
  buf.pendingScrollback = [];
  buf.feed("\r\nextra background line");
  assert.equal(buf.pendingScrollback.length, 0);
});

test("isMaskedEchoChunk detects mask-only output without false-triggering on globs like ls *", () => {
  assert.equal(isMaskedEchoChunk("*", ["a"]), true);
  assert.equal(isMaskedEchoChunk("***", ["a", "b", "c"]), true);
  assert.equal(isMaskedEchoChunk("•••", ["p", "w", "d"]), true);
  assert.equal(isMaskedEchoChunk("ls *", ["l", "s", " ", "*"]), false);
  assert.equal(isMaskedEchoChunk("*", ["*"]), false);
  assert.equal(isMaskedEchoChunk("", ["a"]), false);
});

test("renderCastFrameHtml replays PTY escapes, backspaces, BEL, and resizes cleanly", () => {
  const cast = {
    width: 80,
    height: 24,
    events: [
      { t: 0.1, type: "o", data: "\x1b(B\x1b[32mroot@box\x1b[0m:~# cat ./serv\x07ice\x08\x08\x08\x1b[K" },
      { t: 0.5, type: "o", data: "ices/\r\n" },
      { t: 1.0, type: "r", cols: 120, rows: 36 },
      { t: 1.2, type: "o", data: "ok\r\n" },
    ],
  };

  const frame1 = renderCastFrameHtml(cast, 0.8);
  assert.equal(frame1.cols, 80);
  assert.equal(frame1.rows, 24);
  assert.ok(!frame1.plainText.includes("\x07"));
  assert.ok(!frame1.plainText.includes("\x08"));
  assert.ok(frame1.plainText.includes("root@box:~# cat ./services/"));
  assert.ok(frame1.html.includes("ansi-fg-32"));
  assert.ok(!frame1.plainText.includes("ok"));

  const frame2 = renderCastFrameHtml(cast, 1.5);
  assert.equal(frame2.cols, 120);
  assert.equal(frame2.rows, 36);
  assert.ok(frame2.plainText.includes("ok"));
});

test("advanceCastReplay skips redundant renders on no-op ticks and resets on backward scrub", () => {
  const cast = {
    width: 80,
    height: 24,
    events: [
      { t: 0.2, type: "o", data: "first\r\n" },
      { t: 1.0, type: "r", cols: 100, rows: 30 },
      { t: 1.5, type: "o", data: "second\r\n" },
    ],
  };

  const s1 = advanceCastReplay(cast, 0.5);
  assert.equal(s1.changed, true);
  assert.equal(s1.rebuilt, true);
  assert.ok(s1.plainText.includes("first"));

  // Tick with no new events returns changed=false and html=null
  const s2 = advanceCastReplay(cast, 0.8);
  assert.equal(s2.changed, false);
  assert.equal(s2.html, null);

  // Forward past resize + second output
  const s3 = advanceCastReplay(cast, 1.6);
  assert.equal(s3.changed, true);
  assert.equal(s3.rebuilt, false);
  assert.equal(s3.cols, 100);
  assert.equal(s3.rows, 30);
  assert.ok(s3.plainText.includes("second"));

  // Backward scrub resets buffer cleanly
  const s4 = advanceCastReplay(cast, 0.3);
  assert.equal(s4.changed, true);
  assert.equal(s4.rebuilt, true);
  assert.equal(s4.cols, 80);
  assert.equal(s4.rows, 24);
  assert.ok(s4.plainText.includes("first"));
  assert.ok(!s4.plainText.includes("second"));
});

test("detectSensitivePrompt avoids false positives on Windows prompts and mid-command colons/redirects", () => {
  const safeCases = [
    { prevRowText: "Your password was updated successfully", cursorPrefixText: "PS C:\\Users\\admin> ", cursorRowText: "PS C:\\Users\\admin> " },
    { prevRowText: "API token created", cursorPrefixText: "C:\\Users\\admin>", cursorRowText: "C:\\Users\\admin>" },
    { prevRowText: "Enter password to continue", cursorPrefixText: "root@host:~$ curl http:", cursorRowText: "root@host:~$ curl http:" },
    { prevRowText: "passwd file modified", cursorPrefixText: "root@host:~$ cat a >", cursorRowText: "root@host:~$ cat a >" },
    { prevRowText: "token secret key", cursorPrefixText: "ops@prod:~/app$ docker run -p 80:", cursorRowText: "ops@prod:~/app$ docker run -p 80:" },
  ];
  for (const ctx of safeCases) {
    assert.equal(detectSensitivePrompt(ctx).sensitive, false, `unexpected lock for: ${ctx.cursorPrefixText}`);
  }
});

test("extractCommandFromPromptRow recovers command after shell prompt at line end only", () => {
  assert.equal(extractCommandFromPromptRow("root@host:~# docker ps", "root@host:~# docker ps"), "docker ps");
  assert.equal(extractCommandFromPromptRow("[ops@web logs]$ tail -f ", "[ops@web logs]$ tail -f "), "tail -f ");
  assert.equal(extractCommandFromPromptRow("PS C:\\Users\\admin> dir ", "PS C:\\Users\\admin> dir "), "dir ");
  assert.equal(extractCommandFromPromptRow("root@host:~# ", "root@host:~# "), "");
  // Mid-line cursor must not extract
  assert.equal(extractCommandFromPromptRow("root@host:~# git", "root@host:~# git status"), null);
  // REPL / sensitive prompts must return null
  assert.equal(extractCommandFromPromptRow("mysql> select 1", "mysql> select 1"), null);
  assert.equal(extractCommandFromPromptRow("Password: abc", "Password: abc"), null);
});

test("getCommandSuggestions supports sudo prefix, expanded catalog, and secret blocking", () => {
  const sudoMatches = getCommandSuggestions("sudo sys", [], 6);
  assert.ok(sudoMatches.some((m) => m.cmd === "sudo systemctl status " && m.suffix === "temctl status "));

  // Expanded catalog commands match without history
  assert.ok(getCommandSuggestions("vi", [], 6).some((m) => m.cmd === "vim "));
  assert.ok(getCommandSuggestions("ps -e", [], 6).some((m) => m.cmd.startsWith("ps -ef")));
  assert.ok(getCommandSuggestions("docker i", [], 6).some((m) => m.cmd === "docker images"));
  assert.ok(getCommandSuggestions("git p", [], 6).some((m) => m.cmd === "git pull"));

  // Sensitive commands remain blocked even with sudo prefix
  assert.deepEqual(getCommandSuggestions("sudo passwd root", [], 6), []);
  assert.deepEqual(getCommandSuggestions("export SECRET_KEY=abc", [], 6), []);
});

test("stripAnsiForEcho removes CSI, OSC, DCS, private CSI, charset, and 2-byte ESC sequences", () => {
  const raw = "\x1b]0;title\x07\x1bP+q436f\x1b\\\x1b[>4;m\x1b(B\x1b[32mops@box\x1b[0m:~$ \x1b=docker ps\r\n";
  assert.equal(stripAnsiForEcho(raw), "ops@box:~$ docker ps\n");
  assert.equal(stripAnsiForEcho("\x1b[>4;m\x1bP+q436f\x1b\\hello"), "hello");
});

test("MiniTerminalBuffer cursorPrefixRaw preserves Tab-completed trailing spaces and handles spaced prompts", () => {
  const buf = new MiniTerminalBuffer(80, 12);
  buf.feed("root@host:~# systemctl ");
  const ctx1 = buf.getRecentPromptContext();
  assert.equal(ctx1.cursorPrefixRaw, "root@host:~# systemctl ");
  assert.equal(extractCommandFromPromptRow(ctx1.cursorPrefixRaw, ctx1.cursorRowText), "systemctl ");

  buf.feed("\r\nops@box:~/my repo (main)$ docker ");
  const ctx2 = buf.getRecentPromptContext();
  assert.equal(extractCommandFromPromptRow(ctx2.cursorPrefixRaw, ctx2.cursorRowText), "docker ");

  // Cursor moved left 3 chars (mid-line edit): must return null
  buf.feed("\x1b[3D");
  const ctx3 = buf.getRecentPromptContext();
  assert.equal(extractCommandFromPromptRow(ctx3.cursorPrefixRaw, ctx3.cursorRowText), null);
});

test("isNormalShellPrompt only matches true empty shell prompts and rejects arbitrary trailing symbols", () => {
  const validPrompts = [
    "root@host:~# ",
    "ops@box:~/my repo (main)$ ",
    "[ops@web /etc]# ",
    "PS C:\\Users\\admin> ",
    "❯ ",
    "~ % ",
  ];
  for (const p of validPrompts) {
    assert.equal(isNormalShellPrompt(p), true, `expected true for shell prompt: ${p}`);
  }

  const invalidPrompts = [
    "Enter OTP: 123#",
    "Downloading 45%",
    "Password#",
    "foo bar $",
    "user@host: password: abc#",
    "mysql> ",
    "postgres=# ",
  ];
  for (const p of invalidPrompts) {
    assert.equal(isNormalShellPrompt(p), false, `expected false for non-prompt: ${p}`);
  }
});

test("charDisplayWidth classifies ASCII, CJK wide/fullwidth, combining marks, and wide emoji", () => {
  assert.equal(charDisplayWidth("a"), 1);
  assert.equal(charDisplayWidth(" "), 1);
  assert.equal(charDisplayWidth("中"), 2);
  assert.equal(charDisplayWidth("。"), 2);
  assert.equal(charDisplayWidth("，"), 2);
  assert.equal(charDisplayWidth("Ａ"), 2);
  assert.equal(charDisplayWidth("\u0301"), 0);
  assert.equal(charDisplayWidth("\u3099"), 0);
  assert.equal(charDisplayWidth("\u302a"), 0);
  assert.equal(charDisplayWidth("\x07"), 0);
  assert.equal(charDisplayWidth("🚀"), 2);
  assert.equal(charDisplayWidth("✅"), 2);
  assert.equal(charDisplayWidth("❌"), 2);
});

test("MiniTerminalBuffer tracks CJK 2-column width and Vim incremental updates", () => {
  const buf = new MiniTerminalBuffer(60, 12);
  buf.feed("\x1b[?1049h\x1b[H# ThoughtFlow 容器默认配置模板。");
  // "# ThoughtFlow " (14 cols) + "容"(2) + "器"(2) => next col is 19 (1-based)
  // Overwrite starting at "容" (col 15) or after "容" (col 17)
  assert.equal(buf.cursorCol, 14 + 9 * 2); // 32
  buf.feed("\x1b[1;17HX器默认配置模板。");
  assert.equal(buf.getPlainText(), "# ThoughtFlow 容X器默认配置模板。");

  // Overwriting left or right half of a wide char cleans the orphaned half
  const b2 = new MiniTerminalBuffer(40, 8);
  b2.feed("中文测试");
  b2.feed("\x1b[1;2HA"); // overwrite right half of "中" (col 1, 0-based)
  assert.equal(b2.getPlainText(), " A文测试");
  b2.feed("\x1b[1;3HB"); // overwrite left half of "文" (col 2, 0-based)
  assert.equal(b2.getPlainText(), " AB 测试");

  // Wide char at last column wraps cleanly to next line
  const b3 = new MiniTerminalBuffer(20, 8);
  b3.feed("1234567890123456789中");
  assert.equal(b3.getPlainText(), "1234567890123456789\n中");

  // Resize cutting through wide char cleans split cell
  const b4 = new MiniTerminalBuffer(24, 8);
  b4.feed("1234567890123456789中");
  b4.resize(20, 8);
  assert.equal(b4.getPlainText(), "1234567890123456789");
});

test("MiniTerminalBuffer supports scroll regions, IL/DL/RI, private CSI, DCS, and 256-color SGR", () => {
  const buf = new MiniTerminalBuffer(40, 8);
  buf.feed("\x1b[?1049h");
  // Set scroll region rows 1..7 (leaving row 8 as status line)
  buf.feed("\x1b[1;7r");
  buf.feed("\x1b[8;1HSTATUS");
  buf.feed("\x1b[1;1Hline1\r\nline2\r\nline3\r\nline4\r\nline5\r\nline6\r\nline7");
  // Scroll region up by 1 line (lineFeed at row 7)
  buf.feed("\r\nline8");
  const lines = buf.getPlainText().split("\n");
  assert.equal(lines[0], "line2");
  assert.equal(lines[6], "line8");
  assert.equal(lines[7], "STATUS");

  // Reverse Index at top of scroll region scrolls down without touching STATUS
  buf.feed("\x1b[1;1H\x1bMline0");
  const linesAfterRi = buf.getPlainText().split("\n");
  assert.equal(linesAfterRi[0], "line0");
  assert.equal(linesAfterRi[6], "line7");
  assert.equal(linesAfterRi[7], "STATUS");

  // Insert line (CSI L) and Delete line (CSI M)
  buf.feed("\x1b[2;1H\x1b[1Linserted");
  assert.equal(buf.getPlainText().split("\n")[1], "inserted");
  assert.equal(buf.getPlainText().split("\n")[7], "STATUS");
  buf.feed("\x1b[2;1H\x1b[1M");
  assert.equal(buf.getPlainText().split("\n")[1], "line2");

  // Private CSI (>4;2m), DCS (+q436f), and 256-color SGR (38;5;7m) must not leak text or set dim/inv
  const b5 = new MiniTerminalBuffer(40, 8);
  b5.feed("\x1b[>4;2m\x1bP+q436f\x1b\\\x1b[38;5;7m正常中文");
  assert.equal(b5.getPlainText(), "正常中文");
  const html = b5.renderHtml({ focused: false });
  assert.ok(!html.includes("ansi-dim"));
  assert.ok(!html.includes("ansi-inv"));
  assert.ok(html.includes("ansi-fg-37"));
});

test("MiniTerminalBuffer handles scrollBottom IL/DL, main-screen DL scrollback, VT500 recovery, 256-color reset, CSI intermediates, and post-resize altScreen exit", () => {
  // CSI M / CSI L at scrollBottom row clears the bottom line without touching status row
  const b1 = new MiniTerminalBuffer(40, 8);
  b1.feed("\x1b[?1049h\x1b[1;7r\x1b[8;1HSTATUS");
  b1.feed("\x1b[7;1HBOTTOM_LINE\x1b[7;1H\x1b[1M");
  assert.equal(b1.getPlainText().split("\n")[6], "");
  assert.equal(b1.getPlainText().split("\n")[7], "STATUS");
  b1.feed("\x1b[7;1HBOTTOM_LINE2\x1b[7;1H\x1b[1L");
  assert.equal(b1.getPlainText().split("\n")[6], "");
  assert.equal(b1.getPlainText().split("\n")[7], "STATUS");

  // Main screen CSI M at row 0 deletes in place without polluting scrollback
  const b2 = new MiniTerminalBuffer(40, 8);
  b2.feed("line1\r\nline2\r\nline3\x1b[1;1H\x1b[1M");
  assert.equal(b2.scrollback.length, 0);
  assert.equal(b2.getPlainText(), "line2\nline3");

  // VT500 recovery: ESC ESC \, aborted DCS -> CSI, BEL inside DCS, C1 ST, CAN, interrupted CSI
  const b3 = new MiniTerminalBuffer(40, 8);
  b3.feed("\x1bPfoo\x1b\x1b\\A");
  b3.feed("\x1bPbroken\x1b[1;2HB");
  b3.feed("\x1bPdata\x07more\x1b\\C");
  b3.feed("\x1bPdata\u009cD");
  b3.feed("\x1bPfoo\x18E");
  b3.feed("\x1b[12\x1b[32mF");
  assert.equal(b3.getPlainText(), "ABCDEF");
  assert.equal(b3.parserState, "normal");

  // Unmapped 256-color / truecolor SGR clears previous color; colon subparams & bright bg work
  const b4 = new MiniTerminalBuffer(40, 8);
  b4.feed("\x1b[31mRED\x1b[38;5;242mGRAY\x1b[38:5:7mW\x1b[48;5;9mB\x1b[0m\x1b[34mBLUE\x1b[38;2;10;20;30mPLAIN");
  const html4 = b4.renderHtml({ focused: false });
  assert.ok(!html4.includes('ansi-fg-31">REDGRAY'));
  assert.ok(html4.includes(">GRAY<"));
  assert.ok(html4.includes('ansi-fg-37">W<'));
  assert.ok(html4.includes('ansi-bg-101">B<'));
  assert.ok(!html4.includes('ansi-fg-34">BLUEPLAIN'));
  assert.ok(html4.includes(">PLAIN<"));

  // CSI sequences with intermediate bytes (0x20..0x2f) must not dispatch to @ / r
  const b5 = new MiniTerminalBuffer(40, 8);
  b5.feed("\x1b[1;7r\x1b[8;1HKEEP\x1b[1;1HABCDEF\x1b[1;1H\x1b[2 @\x1b[1;1;5;10;7$r");
  assert.equal(b5.getPlainText().split("\n")[0], "ABCDEF");
  assert.equal(b5.scrollTop, 0);
  assert.equal(b5.scrollBottom, 6);

  // Resizing while in altScreen resizes savedMain upon leaving altScreen
  const b6 = new MiniTerminalBuffer(40, 10);
  b6.feed("main screen text\x1b[?1049h");
  b6.resize(60, 12);
  b6.feed("\x1b[?1049l");
  assert.equal(b6.rows, 12);
  assert.equal(b6.cols, 60);
  assert.equal(b6.screen.length, 12);
  assert.equal(b6.screen[0].length, 60);
  assert.ok(b6.getPlainText().startsWith("main screen text"));
});

test("shouldReconnectTerminalOnKeydown allows plain Enter only on disconnected active workbench terminal", () => {
  const base = {
    key: "Enter",
    status: "closed",
    currentView: "workbench",
    hasActiveTab: true,
    hasOpenOverlay: false,
    targetIsOtherControl: false,
  };
  assert.equal(shouldReconnectTerminalOnKeydown(base), true);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, status: "error" }), true);

  // Must not trigger when open or connecting
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, status: "open" }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, status: "connecting" }), false);

  // Must not trigger with modifiers, auto-repeat, or IME composition
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, ctrlKey: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, metaKey: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, altKey: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, shiftKey: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, repeat: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, isComposing: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, keyCode: 229 }), false);

  // Must not trigger outside workbench, without active tab, with overlay, on other control, or when defaultPrevented
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, currentView: "assets" }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, hasActiveTab: false }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, hasOpenOverlay: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, targetIsOtherControl: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, defaultPrevented: true }), false);
  assert.equal(shouldReconnectTerminalOnKeydown({ ...base, key: " " }), false);
});

test("MiniTerminalBuffer writeSystemLine resets SGR and avoids overwriting non-empty rows", () => {
  // 1. Stale reverse/background SGR must not leak into system line
  const b1 = new MiniTerminalBuffer(80, 10);
  b1.feed("\x1b[7;41mALERT");
  b1.writeSystemLine("[SSHWard] disconnected", "warn");
  const html1 = b1.renderHtml({ focused: false });
  assert.ok(html1.includes('ansi-fg-33">[SSHWard] disconnected</span>'));
  assert.ok(!html1.includes('ansi-bg-41">[SSHWard]'));
  assert.ok(!html1.includes('ansi-inv">[SSHWard]'));

  // 2. Trailing \r leaves cursorCol=0 on non-empty row: writeSystemLine must advance line first
  const b2 = new MiniTerminalBuffer(80, 10);
  b2.feed("Progress 50%\r");
  assert.equal(b2.cursorCol, 0);
  b2.writeSystemLine("[SSHWard] done", "sys");
  assert.deepEqual(b2.getPlainText().split("\n"), ["Progress 50%", "[SSHWard] done", ""]);

  // 3. Cursor moved up above later non-empty rows: writeSystemLine appends below existing output
  const b3 = new MiniTerminalBuffer(80, 10);
  b3.feed("line-0\r\nline-1\r\nline-2\x1b[2A");
  assert.equal(b3.cursorRow, 0);
  b3.writeSystemLine("[SSHWard] system notice", "err");
  assert.deepEqual(b3.getPlainText().split("\n"), [
    "line-0",
    "line-1",
    "line-2",
    "[SSHWard] system notice",
    "",
  ]);
});

test("Terminal connection state machine handles initial connect, dedup, altScreen disconnect, manual cancel, and failure", () => {
  const makeRt = () => ({
    ws: null,
    connectSeq: 0,
    status: "idle",
    tuiMode: false,
    lastErrorShown: false,
    replMode: false,
    forceScrollBottom: false,
    buffer: new MiniTerminalBuffer(80, 12),
  });
  const makeMockWs = (readyState = 1) => {
    let closedCount = 0;
    return {
      readyState,
      onopen: () => {},
      onmessage: () => {},
      onerror: () => {},
      onclose: () => {},
      close() {
        closedCount += 1;
        this.readyState = 3;
      },
      get closedCount() {
        return closedCount;
      },
    };
  };

  // P0 regression guard: newly initialized idle runtime must pass open trigger and start connect
  const rt = makeRt();
  assert.equal(shouldOpenAssetTriggerConnect(rt), true);
  assert.equal(shouldStartTerminalConnect(rt), true);
  const first = beginTerminalConnect(rt, { preserveHistory: false });
  assert.deepEqual(first, { started: true, seq: 1 });
  assert.equal(rt.status, "connecting");

  // While ticket is in flight (status="connecting", ws=null), duplicate open/Enter must be suppressed
  assert.equal(shouldOpenAssetTriggerConnect(rt), false);
  assert.equal(shouldStartTerminalConnect(rt, { force: false }), false);
  assert.deepEqual(beginTerminalConnect(rt, { preserveHistory: true, force: false }), { started: false, seq: 1 });
  assert.equal(shouldReconnectTerminalOnKeydown({ key: "Enter", status: rt.status }), false);

  // Forced reconnect increments seq and works
  const forced = beginTerminalConnect(rt, { preserveHistory: true, force: true });
  assert.deepEqual(forced, { started: true, seq: 2 });

  // Active CONNECTING socket cancelled via Disconnect: handlers detached, status immediately closed, Enter ready
  const connectingWs = makeMockWs(0);
  rt.ws = connectingWs;
  const cancelled = cancelOrDisconnectTerminal(rt);
  assert.equal(cancelled.changed, true);
  assert.equal(cancelled.wasConnecting, true);
  assert.equal(connectingWs.closedCount, 1);
  assert.equal(connectingWs.onopen, null);
  assert.equal(connectingWs.onmessage, null);
  assert.equal(connectingWs.onerror, null);
  assert.equal(connectingWs.onclose, null);
  assert.equal(rt.ws, null);
  assert.equal(rt.connectSeq, 3);
  assert.equal(rt.status, "closed");
  assert.ok(rt.buffer.getPlainText().includes("已取消当前建连"));
  assert.equal(shouldReconnectTerminalOnKeydown({ key: "Enter", status: rt.status }), true);
  assert.equal(shouldOpenAssetTriggerConnect(rt), true);

  // Reconnect via Enter -> open -> enter altScreen (vim) -> socket error + close(1006)
  const reconn = beginTerminalConnect(rt, { preserveHistory: true });
  assert.deepEqual(reconn, { started: true, seq: 4 });
  const openWs = makeMockWs(1);
  rt.ws = openWs;
  rt.status = "open";
  assert.equal(shouldOpenAssetTriggerConnect(rt), false);
  rt.buffer.feed("ops@host:~$ vim app.py\r\n\x1b[?1049hVIM ALT SCREEN");
  rt.tuiMode = rt.buffer.altScreen;
  assert.equal(rt.buffer.altScreen, true);

  applyTerminalSocketError(rt);
  applyTerminalSocketClose(rt, { code: 1006, reason: "" });
  assert.equal(rt.ws, null);
  assert.equal(rt.status, "closed");
  assert.equal(rt.tuiMode, false);
  assert.equal(rt.buffer.altScreen, false);
  const afterAltClose = rt.buffer.getPlainText();
  assert.ok(afterAltClose.includes("ops@host:~$ vim app.py"));
  assert.ok(afterAltClose.includes("[SSHWARD ERROR]"));
  assert.ok(afterAltClose.includes("连接已关闭 (code=1006)。按 Enter 键可直接重新连接。"));
  assert.ok(!afterAltClose.includes("VIM ALT SCREEN"));
  assert.ok(!afterAltClose.includes("若服务器拒绝认证"));

  // Next Enter reconnect preserves both shell history AND altScreen disconnect diagnostics
  const afterCloseReconn = beginTerminalConnect(rt, { preserveHistory: true });
  assert.deepEqual(afterCloseReconn, { started: true, seq: 5 });
  const afterPreserve = rt.buffer.getPlainText();
  assert.ok(afterPreserve.includes("ops@host:~$ vim app.py"));
  assert.ok(afterPreserve.includes("[SSHWARD ERROR]"));

  // Simulated connect failure (e.g. HTTP 502): status="error", Retry via Enter allowed, history preserved
  applyTerminalConnectFailure(rt, "HTTP 502");
  assert.equal(rt.status, "error");
  assert.ok(rt.buffer.getPlainText().includes("建连失败: HTTP 502"));
  assert.equal(shouldReconnectTerminalOnKeydown({ key: "Enter", status: rt.status }), true);

  // Manual disconnect on OPEN or half-open CLOSING socket immediately moves to closed & exits altScreen
  const closingWs = makeMockWs(2);
  rt.ws = closingWs;
  rt.status = "open";
  assert.equal(shouldOpenAssetTriggerConnect(rt), true);
  rt.buffer.feed("\x1b[?1049htop screen");
  rt.tuiMode = true;
  const disc = cancelOrDisconnectTerminal(rt);
  assert.equal(disc.changed, true);
  assert.equal(disc.wasConnecting, false);
  assert.equal(closingWs.closedCount, 1);
  assert.equal(rt.status, "closed");
  assert.equal(rt.tuiMode, false);
  assert.equal(rt.buffer.altScreen, false);
  assert.ok(rt.buffer.getPlainText().includes("已主动断开终端连接"));
  assert.equal(detachTerminalSocket(rt), false);

  // 1006 close without prior error includes auth hint
  rt.lastErrorShown = false;
  applyTerminalSocketClose(rt, { code: 1006, reason: "" });
  assert.ok(rt.buffer.getPlainText().includes("若服务器拒绝认证"));

  // P3 first-connect failure history preservation (never reached open -> reopening existing tab preserves failure)
  const freshRt = makeRt();
  assert.deepEqual(beginTerminalConnect(freshRt, { preserveHistory: false }), { started: true, seq: 1 });
  applyTerminalConnectFailure(freshRt, "HTTP 502");
  assert.equal(freshRt.status, "error");
  assert.deepEqual(beginTerminalConnect(freshRt, { preserveHistory: true }), { started: true, seq: 2 });
  assert.ok(freshRt.buffer.getPlainText().includes("建连失败: HTTP 502"));
});

test("shouldReconnectTerminalOnInput triggers only on single newline/CR when disconnected", () => {
  const base = {
    status: "closed",
    currentView: "workbench",
    hasActiveTab: true,
    hasOpenOverlay: false,
    targetIsOtherControl: false,
  };
  assert.equal(shouldReconnectTerminalOnInput("\n", base), true);
  assert.equal(shouldReconnectTerminalOnInput("\r", { ...base, status: "error" }), true);

  assert.equal(shouldReconnectTerminalOnInput("a", base), false);
  assert.equal(shouldReconnectTerminalOnInput("\r\n", base), false);
  assert.equal(shouldReconnectTerminalOnInput("ls\n", base), false);
  assert.equal(shouldReconnectTerminalOnInput("\n", { ...base, status: "open" }), false);
  assert.equal(shouldReconnectTerminalOnInput("\n", { ...base, status: "connecting" }), false);
  assert.equal(shouldReconnectTerminalOnInput("\n", { ...base, hasOpenOverlay: true }), false);
  assert.equal(shouldReconnectTerminalOnInput("\n", { ...base, currentView: "assets" }), false);
});

test("writeTerminalFatalNotice clears custom scroll region, exits altScreen, and preserves history", () => {
  const rt = {
    ws: null,
    connectSeq: 1,
    status: "open",
    tuiMode: false,
    lastErrorShown: false,
    replMode: false,
    forceScrollBottom: false,
    buffer: new MiniTerminalBuffer(80, 10),
  };

  // Main screen with restricted scroll region
  rt.buffer.feed("ops@host:~$ cat /etc/hosts\r\n127.0.0.1 localhost\x1b[2;6r");
  assert.equal(rt.buffer.scrollTop, 1);
  assert.equal(rt.buffer.scrollBottom, 5);
  writeTerminalFatalNotice(rt, "[SSHWARD ERROR] SSH handshake failed", "err");
  assert.equal(rt.lastErrorShown, true);
  assert.equal(rt.tuiMode, false);
  assert.equal(rt.buffer.scrollTop, 0);
  assert.equal(rt.buffer.scrollBottom, 9);
  const mainText = rt.buffer.getPlainText();
  assert.ok(mainText.includes("127.0.0.1 localhost"));
  assert.ok(mainText.includes("[SSHWARD ERROR] SSH handshake failed"));

  // Inside altScreen (kicked / timeout): exits altScreen first so notice survives reconnect
  rt.buffer.feed("\x1b[?1049hTOP SCREEN");
  rt.tuiMode = true;
  writeTerminalFatalNotice(rt, "[SSHWARD KICKED] Terminated by admin", "err");
  assert.equal(rt.buffer.altScreen, false);
  assert.equal(rt.tuiMode, false);
  const afterKick = rt.buffer.getPlainText();
  assert.ok(afterKick.includes("[SSHWARD KICKED] Terminated by admin"));
  assert.ok(!afterKick.includes("TOP SCREEN"));

  writeTerminalFatalNotice(rt, "[SSHWARD TIMEOUT] Session idle timeout", "warn");
  assert.ok(rt.buffer.getPlainText().includes("[SSHWARD TIMEOUT] Session idle timeout"));

  rt.buffer.prepareForReconnect();
  const afterReconn = rt.buffer.getPlainText();
  assert.ok(afterReconn.includes("[SSHWARD KICKED] Terminated by admin"));
  assert.ok(afterReconn.includes("[SSHWARD TIMEOUT] Session idle timeout"));
});

test("MiniTerminalBuffer writeSystemLine starts on new line after prompt and prepareForReconnect preserves history", () => {
  const buf = new MiniTerminalBuffer(80, 10);
  // Start at column 0: no leading blank line; trailing \r\n places cursor on row 1
  buf.writeSystemLine("[SSHWard] connected", "sys");
  assert.equal(buf.cursorRow, 1);
  assert.equal(buf.getPlainText(), "[SSHWard] connected\n");

  // Remote prompt without trailing newline, plus interrupted CSI sequence before disconnect
  buf.feed("rangh@workstation:~/app$ \x1b[32");
  buf.writeSystemLine("[SSHWARD ERROR] WebSocket 通道异常", "err");
  const linesAfterErr = buf.getPlainText().split("\n");
  assert.equal(linesAfterErr[0], "[SSHWard] connected");
  assert.equal(linesAfterErr[1], "rangh@workstation:~/app$");
  assert.equal(linesAfterErr[2], "[SSHWARD ERROR] WebSocket 通道异常");

  // Subsequent system line starts at col 0 without extra blank gap
  buf.writeSystemLine("[SSHWard] 终端 WebSocket 连接已关闭。按 Enter 键可直接重新连接。", "warn");
  const linesAfterClose = buf.getPlainText().split("\n");
  assert.equal(linesAfterClose[3], "[SSHWard] 终端 WebSocket 连接已关闭。按 Enter 键可直接重新连接。");

  // prepareForReconnect preserves main-screen history and exits stale altScreen / SGR / scroll region
  buf.feed("\x1b[?1049h\x1b[2;6r\x1b[31mvim inside altScreen");
  assert.equal(buf.altScreen, true);
  buf.prepareForReconnect();
  assert.equal(buf.altScreen, false);
  assert.equal(buf.scrollTop, 0);
  assert.equal(buf.scrollBottom, buf.rows - 1);
  assert.equal(buf.parserState, "normal");
  assert.deepEqual(buf.sgr, { fg: "", bg: "", bold: false, dim: false, inv: false });
  buf.writeSystemLine("[SSHWard] 正在重新连接...", "sys");
  const finalLines = buf.getPlainText().split("\n");
  assert.ok(finalLines.includes("rangh@workstation:~/app$"));
  assert.ok(finalLines.includes("[SSHWard] 正在重新连接..."));
  assert.ok(!finalLines.some((l) => l.includes("vim inside altScreen")));
});
