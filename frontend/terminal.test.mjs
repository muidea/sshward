import test from "node:test";
import assert from "node:assert/strict";
import {
  MiniTerminalBuffer,
  detectNonShellReplPrompt,
  detectSensitivePrompt,
  getCommandSuggestions,
  isMaskedEchoChunk,
  isSensitiveCommandLine,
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
