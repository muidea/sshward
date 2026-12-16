export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function emptyCell() {
  return { ch: " ", style: "" };
}

const COMBINING_MARK_RE = /\p{Mn}|\p{Me}/u;

export function charDisplayWidth(ch) {
  const cp = String(ch || "").codePointAt(0);
  if (cp === undefined) return 0;
  if (cp >= 0x20 && cp < 0x7f) return 1;
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) return 0;
  if (
    (cp >= 0x0300 && cp <= 0x036f)
    || (cp >= 0x1ab0 && cp <= 0x1aff)
    || (cp >= 0x1dc0 && cp <= 0x1dff)
    || (cp >= 0x200b && cp <= 0x200d)
    || (cp >= 0x20d0 && cp <= 0x20ff)
    || (cp >= 0xfe00 && cp <= 0xfe0f)
    || (cp >= 0xfe20 && cp <= 0xfe2f)
    || cp === 0xfeff
    || (cp >= 0xe0100 && cp <= 0xe01ef)
    || COMBINING_MARK_RE.test(String.fromCodePoint(cp))
  ) {
    return 0;
  }
  if (
    (cp >= 0x1100 && cp <= 0x115f)
    || cp === 0x231a
    || cp === 0x231b
    || cp === 0x2329
    || cp === 0x232a
    || (cp >= 0x23e9 && cp <= 0x23ec)
    || cp === 0x23f0
    || cp === 0x23f3
    || cp === 0x25fd
    || cp === 0x25fe
    || cp === 0x2614
    || cp === 0x2615
    || (cp >= 0x2648 && cp <= 0x2653)
    || cp === 0x267f
    || cp === 0x2693
    || cp === 0x26a1
    || cp === 0x26aa
    || cp === 0x26ab
    || cp === 0x26bd
    || cp === 0x26be
    || cp === 0x26c4
    || cp === 0x26c5
    || cp === 0x26ce
    || cp === 0x26d4
    || cp === 0x26ea
    || cp === 0x26f2
    || cp === 0x26f3
    || cp === 0x26f5
    || cp === 0x26fa
    || cp === 0x26fd
    || cp === 0x2705
    || cp === 0x270a
    || cp === 0x270b
    || cp === 0x2728
    || cp === 0x274c
    || cp === 0x274e
    || (cp >= 0x2753 && cp <= 0x2755)
    || cp === 0x2757
    || (cp >= 0x2795 && cp <= 0x2797)
    || cp === 0x27b0
    || cp === 0x27bf
    || cp === 0x2b1b
    || cp === 0x2b1c
    || cp === 0x2b50
    || cp === 0x2b55
    || (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f)
    || (cp >= 0xa960 && cp <= 0xa97c)
    || (cp >= 0xac00 && cp <= 0xd7a3)
    || (cp >= 0xf900 && cp <= 0xfaff)
    || (cp >= 0xfe10 && cp <= 0xfe19)
    || (cp >= 0xfe30 && cp <= 0xfe6f)
    || (cp >= 0xff00 && cp <= 0xff60)
    || (cp >= 0xffe0 && cp <= 0xffe6)
    || cp === 0x1f004
    || cp === 0x1f0cf
    || cp === 0x1f18e
    || (cp >= 0x1f191 && cp <= 0x1f19a)
    || (cp >= 0x1f200 && cp <= 0x1f265)
    || (cp >= 0x1f300 && cp <= 0x1f64f)
    || (cp >= 0x1f680 && cp <= 0x1f6ff)
    || (cp >= 0x1f7e0 && cp <= 0x1f7f0)
    || (cp >= 0x1f900 && cp <= 0x1f9ff)
    || (cp >= 0x1fa70 && cp <= 0x1faff)
    || (cp >= 0x20000 && cp <= 0x3fffd)
  ) {
    return 2;
  }
  return 1;
}

function makeEmptyRow(cols) {
  const row = new Array(cols);
  for (let i = 0; i < cols; i += 1) row[i] = emptyCell();
  return row;
}

let nextBufferId = 1;

export class MiniTerminalBuffer {
  constructor(cols = 120, rows = 36) {
    this.instanceId = nextBufferId++;
    this.cols = Math.max(20, cols);
    this.rows = Math.max(8, rows);
    this.maxScrollback = 1500;
    this.scrollback = [];
    this.screen = this.#createScreen(this.rows, this.cols);
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.altScreen = false;
    this.savedMain = null;

    this.sgr = { fg: "", bg: "", bold: false, dim: false, inv: false };
    this.parserState = "normal";
    this.csiBuf = "";

    this.fullRenderNeeded = true;
    this.dirtyRows = new Set();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
    this.lastRenderedCursorRow = -1;
    this.lastRenderedCursorCol = -1;
    this.lastRenderedGhost = "";
    this.lastRenderedFocused = false;
  }

  #createScreen(rows, cols) {
    const scr = new Array(rows);
    for (let r = 0; r < rows; r += 1) scr[r] = makeEmptyRow(cols);
    return scr;
  }

  #styleClass() {
    const parts = [];
    if (this.sgr.fg) parts.push(`ansi-fg-${this.sgr.fg}`);
    if (this.sgr.bg) parts.push(`ansi-bg-${this.sgr.bg}`);
    if (this.sgr.bold) parts.push("ansi-bold");
    if (this.sgr.dim) parts.push("ansi-dim");
    if (this.sgr.inv) parts.push("ansi-inv");
    return parts.join(" ");
  }

  clear() {
    this.scrollback = [];
    this.screen = this.#createScreen(this.rows, this.cols);
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.parserState = "normal";
    this.csiBuf = "";
    this.fullRenderNeeded = true;
    this.dirtyRows.clear();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
  }

  #resizeScreen(screen, newCols, newRows) {
    const next = this.#createScreen(newRows, newCols);
    const copyRows = Math.min(newRows, screen.length);
    for (let r = 0; r < copyRows; r += 1) {
      const srcRow = screen[r];
      const copyCols = Math.min(newCols, srcRow.length);
      for (let c = 0; c < copyCols; c += 1) {
        next[r][c] = { ...srcRow[c] };
      }
      if (copyCols > 0 && next[r][copyCols - 1]?.wide) {
        next[r][copyCols - 1] = emptyCell();
      }
    }
    return next;
  }

  resize(newCols, newRows) {
    const cols = Math.max(20, Math.floor(newCols));
    const rows = Math.max(8, Math.floor(newRows));
    if (cols === this.cols && rows === this.rows) return false;

    this.screen = this.#resizeScreen(this.screen, cols, rows);
    this.cols = cols;
    this.rows = rows;
    this.scrollTop = 0;
    this.scrollBottom = rows - 1;
    this.cursorRow = Math.min(this.cursorRow, rows - 1);
    this.cursorCol = Math.min(this.cursorCol, cols - 1);
    this.fullRenderNeeded = true;
    this.dirtyRows.clear();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
    return true;
  }

  prepareForReconnect() {
    if (this.altScreen) {
      this.#leaveAltScreen();
    }
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.parserState = "normal";
    this.csiBuf = "";
    this.sgr = { fg: "", bg: "", bold: false, dim: false, inv: false };
  }

  writeSystemLine(text, kind = "sys") {
    const prefix = kind === "err" ? "\x1b[0;31m" : kind === "warn" ? "\x1b[0;33m" : "\x1b[0;36m";
    this.parserState = "normal";
    this.csiBuf = "";
    const lastNonEmpty = this.#getLastNonEmptyScreenRow();
    if (this.cursorRow < lastNonEmpty) {
      this.cursorRow = lastNonEmpty;
      this.cursorCol = this.cols;
    }
    const rowHasText = this.#rowText(this.screen[this.cursorRow]).length > 0;
    const leading = (this.cursorCol > 0 || rowHasText) ? "\r\n" : "";
    this.feed(`${leading}${prefix}${text}\x1b[0m\r\n`);
  }

  #clearOverwrittenWide(row, col) {
    if (!row || col < 0 || col >= row.length) return;
    const cell = row[col];
    if (cell?.wideCont && col > 0) {
      row[col - 1] = emptyCell();
    } else if (cell?.wide && col + 1 < row.length) {
      row[col + 1] = emptyCell();
    }
  }

  #scrollRegionUp(
    top = this.scrollTop,
    bottom = this.scrollBottom,
    count = 1,
    { recordScrollback = false } = {},
  ) {
    const t = Math.max(0, Math.min(this.rows - 1, top));
    const b = Math.max(0, Math.min(this.rows - 1, bottom));
    if (t > b) return;
    const n = Math.min(Math.max(1, count), b - t + 1);

    if (recordScrollback && t === 0 && b === this.rows - 1) {
      for (let i = 0; i < n; i += 1) {
        const topRow = this.screen.shift();
        if (!this.altScreen && topRow) {
          this.scrollback.push(topRow);
          if (this.scrollback.length > this.maxScrollback) {
            const removed = this.scrollback.length - this.maxScrollback;
            this.scrollback.splice(0, removed);
            if (!this.fullRenderNeeded) {
              this.trimmedScrollbackCount += removed;
            }
          }
          if (!this.fullRenderNeeded) {
            this.pendingScrollback.push(this.#renderRowHtml(topRow));
            if (this.pendingScrollback.length > this.maxScrollback) {
              this.fullRenderNeeded = true;
              this.pendingScrollback = [];
              this.trimmedScrollbackCount = 0;
            }
          }
        }
        this.screen.push(makeEmptyRow(this.cols));
      }
      for (let r = 0; r < this.rows; r += 1) {
        this.dirtyRows.add(r);
      }
      return;
    }

    this.screen.splice(t, n);
    const blankRows = [];
    for (let i = 0; i < n; i += 1) blankRows.push(makeEmptyRow(this.cols));
    this.screen.splice(b - n + 1, 0, ...blankRows);
    for (let r = t; r <= b; r += 1) {
      this.dirtyRows.add(r);
    }
  }

  #scrollRegionDown(top = this.scrollTop, bottom = this.scrollBottom, count = 1) {
    const t = Math.max(0, Math.min(this.rows - 1, top));
    const b = Math.max(0, Math.min(this.rows - 1, bottom));
    if (t > b) return;
    const n = Math.min(Math.max(1, count), b - t + 1);

    this.screen.splice(b - n + 1, n);
    const blankRows = [];
    for (let i = 0; i < n; i += 1) blankRows.push(makeEmptyRow(this.cols));
    this.screen.splice(t, 0, ...blankRows);
    for (let r = t; r <= b; r += 1) {
      this.dirtyRows.add(r);
    }
  }

  #lineFeed() {
    if (this.cursorRow === this.scrollBottom) {
      this.#scrollRegionUp(this.scrollTop, this.scrollBottom, 1, { recordScrollback: true });
    } else if (this.cursorRow + 1 < this.rows) {
      this.cursorRow += 1;
    }
  }

  #putChar(ch) {
    const w = charDisplayWidth(ch);
    if (w === 0) {
      const row = this.screen[this.cursorRow];
      if (!row || this.cursorCol <= 0) return;
      let targetCol = Math.min(this.cursorCol - 1, this.cols - 1);
      if (row[targetCol]?.wideCont && targetCol > 0) {
        targetCol -= 1;
      }
      if (row[targetCol] && !row[targetCol].wideCont) {
        row[targetCol].ch += ch;
        this.dirtyRows.add(this.cursorRow);
      }
      return;
    }

    if (w === 2) {
      if (this.cursorCol >= this.cols - 1) {
        if (this.cursorCol === this.cols - 1) {
          const row = this.screen[this.cursorRow];
          this.#clearOverwrittenWide(row, this.cursorCol);
          row[this.cursorCol] = emptyCell();
          this.dirtyRows.add(this.cursorRow);
        }
        this.cursorCol = 0;
        this.#lineFeed();
      }
      const row = this.screen[this.cursorRow];
      const style = this.#styleClass();
      this.#clearOverwrittenWide(row, this.cursorCol);
      this.#clearOverwrittenWide(row, this.cursorCol + 1);
      row[this.cursorCol] = { ch, style, wide: true };
      row[this.cursorCol + 1] = { ch: "", style, wideCont: true };
      this.dirtyRows.add(this.cursorRow);
      this.cursorCol += 2;
      return;
    }

    if (this.cursorCol >= this.cols) {
      this.cursorCol = 0;
      this.#lineFeed();
    }
    const row = this.screen[this.cursorRow];
    this.#clearOverwrittenWide(row, this.cursorCol);
    row[this.cursorCol] = {
      ch,
      style: this.#styleClass(),
    };
    this.dirtyRows.add(this.cursorRow);
    this.cursorCol += 1;
  }

  #enterAltScreen() {
    if (this.altScreen) return;
    this.savedMain = {
      screen: this.screen,
      cursorRow: this.cursorRow,
      cursorCol: this.cursorCol,
    };
    this.altScreen = true;
    this.screen = this.#createScreen(this.rows, this.cols);
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.fullRenderNeeded = true;
    this.dirtyRows.clear();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
  }

  #leaveAltScreen() {
    if (!this.altScreen) return;
    this.altScreen = false;
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    if (this.savedMain) {
      const saved = this.savedMain;
      const savedCols = saved.screen[0]?.length ?? 0;
      this.screen = (saved.screen.length !== this.rows || savedCols !== this.cols)
        ? this.#resizeScreen(saved.screen, this.cols, this.rows)
        : saved.screen;
      this.cursorRow = Math.min(saved.cursorRow, this.rows - 1);
      this.cursorCol = Math.min(saved.cursorCol, this.cols - 1);
      this.savedMain = null;
    } else {
      this.screen = this.#createScreen(this.rows, this.cols);
      this.cursorRow = 0;
      this.cursorCol = 0;
    }
    this.fullRenderNeeded = true;
    this.dirtyRows.clear();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
  }

  #applyExtendedColor(code, mode, colorIdx) {
    const isFg = code === 38;
    if (mode === 5 && colorIdx >= 0 && colorIdx <= 7) {
      const value = String((isFg ? 30 : 40) + colorIdx);
      if (isFg) this.sgr.fg = value;
      else this.sgr.bg = value;
    } else if (mode === 5 && colorIdx >= 8 && colorIdx <= 15) {
      const value = String((isFg ? 90 : 100) + (colorIdx - 8));
      if (isFg) this.sgr.fg = value;
      else this.sgr.bg = value;
    } else if (mode === 5 || mode === 2) {
      if (isFg) this.sgr.fg = "";
      else this.sgr.bg = "";
    }
  }

  #applySgr(raw) {
    const tokens = raw === "" ? ["0"] : raw.split(";");
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (token.includes(":")) {
        const sub = token.split(":").map((x) => (x === "" ? 0 : Number(x)));
        if ((sub[0] === 38 || sub[0] === 48) && !Number.isNaN(sub[1])) {
          this.#applyExtendedColor(sub[0], sub[1], sub[2]);
        }
        continue;
      }
      const code = token === "" ? 0 : Number(token);
      if (Number.isNaN(code)) continue;
      if (code === 0) {
        this.sgr = { fg: "", bg: "", bold: false, dim: false, inv: false };
      } else if (code === 1) {
        this.sgr.bold = true;
      } else if (code === 2) {
        this.sgr.dim = true;
      } else if (code === 7) {
        this.sgr.inv = true;
      } else if (code === 22) {
        this.sgr.bold = false;
        this.sgr.dim = false;
      } else if (code === 27) {
        this.sgr.inv = false;
      } else if (code === 39) {
        this.sgr.fg = "";
      } else if (code === 49) {
        this.sgr.bg = "";
      } else if ((code >= 30 && code <= 37) || (code >= 90 && code <= 97)) {
        this.sgr.fg = String(code);
      } else if ((code >= 40 && code <= 47) || (code >= 100 && code <= 107)) {
        this.sgr.bg = String(code);
      } else if (code === 38 || code === 48) {
        const nextTok = tokens[i + 1];
        const mode = nextTok !== undefined && !nextTok.includes(":")
          ? (nextTok === "" ? 0 : Number(nextTok))
          : NaN;
        if (mode === 5) {
          const rawIdx = tokens[i + 2];
          const colorIdx = rawIdx !== undefined && rawIdx !== "" ? Number(rawIdx) : NaN;
          this.#applyExtendedColor(code, mode, colorIdx);
          i += 2;
        } else if (mode === 2) {
          this.#applyExtendedColor(code, mode, NaN);
          i += 4;
        }
      }
    }
  }

  #execCsi(cmd, body) {
    const prefix = body[0];
    const isPrivate = prefix === "?" || prefix === ">" || prefix === "<" || prefix === "=";
    const cleanBody = isPrivate ? body.slice(1) : body;
    if (/[ -/]/.test(cleanBody)) return;
    const nums = cleanBody === "" ? [] : cleanBody.split(";").map((x) => (x === "" ? 0 : Number(x)));
    const p1 = nums[0] || 0;
    const p2 = nums[1] || 0;

    if (isPrivate) {
      if (prefix === "?" && (cmd === "h" || cmd === "l")) {
        const codes = cleanBody.split(";");
        if (codes.includes("1049") || codes.includes("1047") || codes.includes("47")) {
          if (cmd === "h") this.#enterAltScreen();
          else this.#leaveAltScreen();
        }
      }
      return;
    }

    switch (cmd) {
      case "m":
        this.#applySgr(cleanBody);
        break;
      case "A":
        this.cursorRow = Math.max(0, this.cursorRow - (p1 || 1));
        break;
      case "B":
        this.cursorRow = Math.min(this.rows - 1, this.cursorRow + (p1 || 1));
        break;
      case "C":
        this.cursorCol = Math.min(this.cols - 1, this.cursorCol + (p1 || 1));
        break;
      case "D":
        this.cursorCol = Math.max(0, this.cursorCol - (p1 || 1));
        break;
      case "G":
        this.cursorCol = Math.max(0, Math.min(this.cols - 1, (p1 || 1) - 1));
        break;
      case "d":
        this.cursorRow = Math.max(0, Math.min(this.rows - 1, (p1 || 1) - 1));
        break;
      case "H":
      case "f":
        this.cursorRow = Math.max(0, Math.min(this.rows - 1, (p1 || 1) - 1));
        this.cursorCol = Math.max(0, Math.min(this.cols - 1, (p2 || 1) - 1));
        break;
      case "r": {
        const top = Math.max(0, Math.min(this.rows - 1, (p1 || 1) - 1));
        const bottom = Math.max(0, Math.min(this.rows - 1, (p2 || this.rows) - 1));
        if (top < bottom) {
          this.scrollTop = top;
          this.scrollBottom = bottom;
        } else {
          this.scrollTop = 0;
          this.scrollBottom = this.rows - 1;
        }
        this.cursorRow = 0;
        this.cursorCol = 0;
        break;
      }
      case "L":
        if (this.cursorRow >= this.scrollTop && this.cursorRow <= this.scrollBottom) {
          this.#scrollRegionDown(this.cursorRow, this.scrollBottom, p1 || 1);
        }
        break;
      case "M":
        if (this.cursorRow >= this.scrollTop && this.cursorRow <= this.scrollBottom) {
          this.#scrollRegionUp(this.cursorRow, this.scrollBottom, p1 || 1);
        }
        break;
      case "S":
        this.#scrollRegionUp(this.scrollTop, this.scrollBottom, p1 || 1);
        break;
      case "T":
        this.#scrollRegionDown(this.scrollTop, this.scrollBottom, p1 || 1);
        break;
      case "K": {
        const row = this.screen[this.cursorRow];
        if (p1 === 0) {
          if (this.cursorCol < this.cols) {
            this.#clearOverwrittenWide(row, this.cursorCol);
            for (let c = this.cursorCol; c < this.cols; c += 1) row[c] = emptyCell();
          }
        } else if (p1 === 1) {
          const end = Math.min(this.cursorCol, this.cols - 1);
          this.#clearOverwrittenWide(row, end);
          for (let c = 0; c <= end; c += 1) row[c] = emptyCell();
        } else if (p1 === 2) {
          this.screen[this.cursorRow] = makeEmptyRow(this.cols);
        }
        this.dirtyRows.add(this.cursorRow);
        break;
      }
      case "J": {
        if (p1 === 0) {
          if (this.cursorCol < this.cols) {
            this.#clearOverwrittenWide(this.screen[this.cursorRow], this.cursorCol);
            for (let c = this.cursorCol; c < this.cols; c += 1) this.screen[this.cursorRow][c] = emptyCell();
          }
          for (let r = this.cursorRow + 1; r < this.rows; r += 1) this.screen[r] = makeEmptyRow(this.cols);
          for (let r = this.cursorRow; r < this.rows; r += 1) this.dirtyRows.add(r);
        } else if (p1 === 1) {
          const end = Math.min(this.cursorCol, this.cols - 1);
          for (let r = 0; r < this.cursorRow; r += 1) this.screen[r] = makeEmptyRow(this.cols);
          this.#clearOverwrittenWide(this.screen[this.cursorRow], end);
          for (let c = 0; c <= end; c += 1) this.screen[this.cursorRow][c] = emptyCell();
          for (let r = 0; r <= this.cursorRow; r += 1) this.dirtyRows.add(r);
        } else if (p1 === 2 || p1 === 3) {
          if (p1 === 3) {
            this.scrollback = [];
            this.pendingScrollback = [];
            this.trimmedScrollbackCount = 0;
          }
          this.screen = this.#createScreen(this.rows, this.cols);
          this.fullRenderNeeded = true;
          this.dirtyRows.clear();
        }
        break;
      }
      case "X": {
        const row = this.screen[this.cursorRow];
        const col = Math.min(this.cursorCol, this.cols - 1);
        const end = Math.min(this.cols, col + Math.max(1, p1));
        this.#clearOverwrittenWide(row, col);
        this.#clearOverwrittenWide(row, end - 1);
        for (let c = col; c < end; c += 1) row[c] = emptyCell();
        this.dirtyRows.add(this.cursorRow);
        break;
      }
      case "P": {
        const row = this.screen[this.cursorRow];
        const col = Math.min(this.cursorCol, this.cols - 1);
        const n = Math.min(Math.max(1, p1), this.cols - col);
        if (row[col]?.wideCont && col > 0) {
          row[col - 1] = emptyCell();
          row[col] = emptyCell();
        }
        const delEnd = col + n - 1;
        if (delEnd < this.cols && row[delEnd]?.wide && delEnd + 1 < this.cols) {
          row[delEnd + 1] = emptyCell();
        }
        row.splice(col, n);
        while (row.length < this.cols) row.push(emptyCell());
        this.dirtyRows.add(this.cursorRow);
        break;
      }
      case "@": {
        const row = this.screen[this.cursorRow];
        const col = Math.min(this.cursorCol, this.cols - 1);
        const n = Math.min(Math.max(1, p1), this.cols - col);
        if (row[col]?.wideCont && col > 0) {
          row[col - 1] = emptyCell();
          row[col] = emptyCell();
        }
        for (let i = 0; i < n; i += 1) row.splice(col, 0, emptyCell());
        row.length = this.cols;
        if (row[this.cols - 1]?.wide) {
          row[this.cols - 1] = emptyCell();
        }
        this.dirtyRows.add(this.cursorRow);
        break;
      }
      default:
        break;
    }
  }

  feed(text) {
    for (const ch of text) {
      const code = ch.codePointAt(0);
      if (code === 0x18 || code === 0x1a) {
        this.parserState = "normal";
        this.csiBuf = "";
        continue;
      }

      if (this.parserState === "osc" || this.parserState === "dcs") {
        if (code === 0x1b) {
          this.parserState = "esc";
        } else if (code === 0x9c || (this.parserState === "osc" && code === 0x07)) {
          this.parserState = "normal";
        }
        continue;
      }

      if (this.parserState === "esc_charset") {
        if (code === 0x1b) {
          this.parserState = "esc";
        } else {
          this.parserState = "normal";
        }
        continue;
      }

      if (this.parserState === "esc") {
        if (code === 0x1b) {
          continue;
        }
        if (ch === "[") {
          this.parserState = "csi";
          this.csiBuf = "";
        } else if (ch === "]") {
          this.parserState = "osc";
        } else if (ch === "P" || ch === "_" || ch === "^" || ch === "X") {
          this.parserState = "dcs";
        } else if (ch === "(" || ch === ")" || ch === "*" || ch === "+" || ch === "#" || ch === "%") {
          this.parserState = "esc_charset";
        } else {
          if (ch === "M") {
            if (this.cursorRow === this.scrollTop) {
              this.#scrollRegionDown(this.scrollTop, this.scrollBottom, 1);
            } else if (this.cursorRow > 0) {
              this.cursorRow -= 1;
            }
          }
          this.parserState = "normal";
        }
        continue;
      }

      if (this.parserState === "csi") {
        if (code === 0x1b) {
          this.parserState = "esc";
          this.csiBuf = "";
          continue;
        }
        if (code >= 0x40 && code <= 0x7e) {
          this.#execCsi(ch, this.csiBuf);
          this.parserState = "normal";
          this.csiBuf = "";
          continue;
        }
        if (code >= 0x20 && code <= 0x3f) {
          this.csiBuf += ch;
          if (this.csiBuf.length > 64) {
            this.parserState = "normal";
            this.csiBuf = "";
          }
          continue;
        }
        if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
          continue;
        }
        this.parserState = "normal";
        this.csiBuf = "";
      }

      if (code === 0x1b) {
        this.parserState = "esc";
      } else if (ch === "\r") {
        this.cursorCol = 0;
      } else if (ch === "\n") {
        this.#lineFeed();
      } else if (code === 0x08) {
        this.cursorCol = Math.max(0, this.cursorCol - 1);
      } else if (ch === "\t") {
        const nextStop = Math.min(this.cols - 1, (Math.floor(this.cursorCol / 8) + 1) * 8);
        while (this.cursorCol < nextStop) this.#putChar(" ");
      } else if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
        // Ignore C0/C1 control chars like BEL
      } else {
        this.#putChar(ch);
      }
    }
  }

  #rowText(row) {
    let s = "";
    for (let c = 0; c < row.length; c += 1) {
      if (row[c].wideCont) continue;
      s += row[c].ch;
    }
    return s.replace(/\s+$/, "");
  }

  getPlainText() {
    const lines = [];
    if (!this.altScreen) {
      for (const r of this.scrollback) lines.push(this.#rowText(r));
    }
    let lastNonEmpty = -1;
    for (let r = 0; r < this.screen.length; r += 1) {
      if (this.#rowText(this.screen[r]).length > 0 || r === this.cursorRow) {
        lastNonEmpty = r;
      }
    }
    for (let r = 0; r <= lastNonEmpty; r += 1) {
      lines.push(this.#rowText(this.screen[r]));
    }
    return lines.join("\n");
  }

  #renderRowHtml(row, cursorCol = -1, focused = false, ghostSuffix = "") {
    if (cursorCol > 0 && cursorCol < row.length && row[cursorCol]?.wideCont) {
      cursorCol -= 1;
    }
    let lastVisible = cursorCol;
    for (let c = row.length - 1; c >= 0; c -= 1) {
      if (row[c].wideCont) continue;
      if (row[c].ch !== " " || row[c].style) {
        if (c > lastVisible) lastVisible = c;
        break;
      }
    }
    if (lastVisible < 0) {
      if (cursorCol >= 0) {
        const cls = focused ? "term-cursor focused" : "term-cursor";
        const ghost = ghostSuffix ? `<span class="term-ghost">${escapeHtml(ghostSuffix)}</span>` : "";
        return `<span class="${cls}"> </span>${ghost}`;
      }
      return " ";
    }

    const out = [];
    let spanStyle = null;
    let spanBuf = "";
    const flushSpan = () => {
      if (!spanBuf) return;
      if (spanStyle) {
        out.push(`<span class="${spanStyle}">${escapeHtml(spanBuf)}</span>`);
      } else {
        out.push(escapeHtml(spanBuf));
      }
      spanBuf = "";
    };

    const limit = Math.max(lastVisible, cursorCol);
    for (let c = 0; c <= limit; c += 1) {
      const cell = c < row.length ? row[c] : emptyCell();
      if (cell.wideCont) continue;
      if (c === cursorCol) {
        flushSpan();
        const cls = focused ? "term-cursor focused" : "term-cursor";
        const curCls = cell.style ? `${cls} ${cell.style}` : cls;
        out.push(`<span class="${curCls}">${escapeHtml(cell.ch)}</span>`);
        if (ghostSuffix) {
          out.push(`<span class="term-ghost">${escapeHtml(ghostSuffix)}</span>`);
        }
        continue;
      }
      if (spanStyle !== cell.style) {
        flushSpan();
        spanStyle = cell.style;
      }
      spanBuf += cell.ch;
    }
    flushSpan();
    return out.join("");
  }

  getCursorRowText() {
    return this.#rowText(this.screen[this.cursorRow]);
  }

  getCursorPrefixRaw() {
    const row = this.screen[this.cursorRow];
    const end = Math.max(0, Math.min(this.cursorCol, row.length));
    let s = "";
    for (let c = 0; c < end; c += 1) {
      if (row[c].wideCont) continue;
      s += row[c].ch;
    }
    return s;
  }

  getCursorPrefixText() {
    return this.getCursorPrefixRaw().replace(/\s+$/, "");
  }

  getRecentPromptContext() {
    const cursorPrefixRaw = this.getCursorPrefixRaw();
    return {
      cursorRowText: this.getCursorRowText(),
      cursorPrefixText: cursorPrefixRaw.replace(/\s+$/, ""),
      cursorPrefixRaw,
      prevRowText: this.cursorRow > 0 ? this.#rowText(this.screen[this.cursorRow - 1]) : "",
    };
  }

  #getLastNonEmptyScreenRow() {
    let lastNonEmpty = this.cursorRow;
    for (let r = this.screen.length - 1; r > this.cursorRow; r -= 1) {
      if (this.#rowText(this.screen[r]).length > 0) {
        lastNonEmpty = r;
        break;
      }
    }
    return lastNonEmpty;
  }

  syncToDom(container, { focused = false, ghostSuffix = "" } = {}) {
    if (!container) return;
    const doc = container.ownerDocument;
    const bufId = String(this.instanceId);
    let scrollbackHost = container.querySelector(":scope > .term-scrollback-host");
    let screenHost = container.querySelector(":scope > .term-screen-host");
    const hostsReady = Boolean(scrollbackHost && screenHost);

    const cursorUnchanged = this.cursorRow === this.lastRenderedCursorRow
      && this.cursorCol === this.lastRenderedCursorCol
      && ghostSuffix === this.lastRenderedGhost;

    if (
      !this.fullRenderNeeded
      && hostsReady
      && container.dataset.termBufId === bufId
      && this.dirtyRows.size === 0
      && this.pendingScrollback.length === 0
      && this.trimmedScrollbackCount === 0
      && cursorUnchanged
    ) {
      if (focused !== this.lastRenderedFocused) {
        const curEl = screenHost.querySelector(".term-cursor");
        if (curEl) curEl.classList.toggle("focused", Boolean(focused));
        this.lastRenderedFocused = focused;
      }
      return;
    }

    const lastNonEmpty = this.#getLastNonEmptyScreenRow();
    const targetCount = lastNonEmpty + 1;

    if (this.fullRenderNeeded || !hostsReady || container.dataset.termBufId !== bufId) {
      if (!hostsReady) {
        container.innerHTML = "";
        scrollbackHost = doc.createElement("div");
        scrollbackHost.className = "term-scrollback-host";
        screenHost = doc.createElement("div");
        screenHost.className = "term-screen-host";
        container.appendChild(scrollbackHost);
        container.appendChild(screenHost);
      }

      if (this.altScreen) {
        scrollbackHost.innerHTML = "";
        scrollbackHost.classList.add("hidden");
      } else {
        scrollbackHost.classList.remove("hidden");
        scrollbackHost.innerHTML = this.scrollback
          .map((r) => `<div class="term-vrow">${this.#renderRowHtml(r)}</div>`)
          .join("");
      }

      const screenParts = [];
      for (let r = 0; r <= lastNonEmpty; r += 1) {
        const isCursorRow = r === this.cursorRow;
        const curCol = isCursorRow ? Math.min(this.cursorCol, this.cols - 1) : -1;
        const rowGhost = isCursorRow && !this.altScreen ? ghostSuffix : "";
        screenParts.push(
          `<div class="term-vrow">${this.#renderRowHtml(this.screen[r], curCol, focused, rowGhost)}</div>`,
        );
      }
      screenHost.innerHTML = screenParts.join("");
      container.dataset.termBufId = bufId;
    } else {
      if (this.altScreen) {
        scrollbackHost.classList.add("hidden");
      } else {
        scrollbackHost.classList.remove("hidden");
        let trimLeft = this.trimmedScrollbackCount;
        while (trimLeft > 0 && scrollbackHost.firstElementChild) {
          scrollbackHost.firstElementChild.remove();
          trimLeft -= 1;
        }
        if (this.pendingScrollback.length > 0) {
          const frag = doc.createDocumentFragment();
          for (const rowHtml of this.pendingScrollback) {
            const div = doc.createElement("div");
            div.className = "term-vrow";
            div.innerHTML = rowHtml;
            frag.appendChild(div);
          }
          scrollbackHost.appendChild(frag);
        }
        while (scrollbackHost.children.length > this.maxScrollback && scrollbackHost.firstElementChild) {
          scrollbackHost.firstElementChild.remove();
        }
      }

      const rowsToUpdate = new Set(this.dirtyRows);
      while (screenHost.children.length < targetCount) {
        const idx = screenHost.children.length;
        const div = doc.createElement("div");
        div.className = "term-vrow";
        screenHost.appendChild(div);
        rowsToUpdate.add(idx);
      }
      while (screenHost.children.length > targetCount && screenHost.lastElementChild) {
        screenHost.lastElementChild.remove();
      }

      if (!cursorUnchanged || focused !== this.lastRenderedFocused) {
        if (this.lastRenderedCursorRow >= 0 && this.lastRenderedCursorRow < targetCount) {
          rowsToUpdate.add(this.lastRenderedCursorRow);
        }
        rowsToUpdate.add(this.cursorRow);
      }

      for (const r of rowsToUpdate) {
        if (r < 0 || r >= targetCount) continue;
        const isCursorRow = r === this.cursorRow;
        const curCol = isCursorRow ? Math.min(this.cursorCol, this.cols - 1) : -1;
        const rowGhost = isCursorRow && !this.altScreen ? ghostSuffix : "";
        screenHost.children[r].innerHTML = this.#renderRowHtml(this.screen[r], curCol, focused, rowGhost);
      }
    }

    this.dirtyRows.clear();
    this.pendingScrollback = [];
    this.trimmedScrollbackCount = 0;
    this.fullRenderNeeded = false;
    this.lastRenderedCursorRow = this.cursorRow;
    this.lastRenderedCursorCol = this.cursorCol;
    this.lastRenderedGhost = ghostSuffix;
    this.lastRenderedFocused = focused;
  }

  renderHtml({ focused = false, ghostSuffix = "" } = {}) {
    const htmlLines = [];
    if (!this.altScreen) {
      for (const r of this.scrollback) {
        htmlLines.push(`<div class="term-vrow">${this.#renderRowHtml(r)}</div>`);
      }
    }
    const lastNonEmpty = this.#getLastNonEmptyScreenRow();
    for (let r = 0; r <= lastNonEmpty; r += 1) {
      const isCursorRow = r === this.cursorRow;
      const curCol = isCursorRow ? Math.min(this.cursorCol, this.cols - 1) : -1;
      const rowGhost = isCursorRow && !this.altScreen ? ghostSuffix : "";
      htmlLines.push(
        `<div class="term-vrow">${this.#renderRowHtml(this.screen[r], curCol, focused, rowGhost)}</div>`,
      );
    }
    return htmlLines.join("");
  }
}

export function stripAnsiForEcho(raw) {
  return String(raw || "")
    .replace(/\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)/g, "")
    .replace(/\x1b[P_^X][\s\S]*?(?:\x1b\\|\x9c)/g, "")
    .replace(/\x1b\[[0-9;:?<>=]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[()*+#%][A-Za-z0-9]/g, "")
    .replace(/\x1b[=>78MDEc\\]/g, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "");
}

export const COMMAND_CATALOG = [
  { cmd: "ls -la", desc: "列出目录详细信息" },
  { cmd: "ls -lht", desc: "按修改时间倒序列出文件" },
  { cmd: "ll", desc: "快捷长格式目录列表" },
  { cmd: "pwd", desc: "显示当前工作目录" },
  { cmd: "cd ..", desc: "返回上一级目录" },
  { cmd: "cd /var/log", desc: "切换至系统日志目录" },
  { cmd: "cd /etc", desc: "切换至系统配置目录" },
  { cmd: "cat ", desc: "查看文件完整内容" },
  { cmd: "less ", desc: "分页浏览文件内容" },
  { cmd: "head -n 50 ", desc: "查看文件前 50 行" },
  { cmd: "tail -n 100 ", desc: "查看文件后 100 行" },
  { cmd: "tail -f /var/log/syslog", desc: "实时追踪系统日志" },
  { cmd: "vim ", desc: "使用 Vim 编辑文件" },
  { cmd: "vi ", desc: "使用 Vi 编辑文件" },
  { cmd: "nano ", desc: "使用 Nano 编辑文件" },
  { cmd: "mkdir -p ", desc: "递归创建目录" },
  { cmd: "cp -a ", desc: "归档复制文件或目录" },
  { cmd: "mv ", desc: "移动或重命名文件" },
  { cmd: "chmod +x ", desc: "赋予文件可执行权限" },
  { cmd: "chown -R ", desc: "递归修改属主与属组" },
  { cmd: "ln -s ", desc: "创建软链接" },
  { cmd: "stat ", desc: "查看文件元数据信息" },
  { cmd: "wc -l ", desc: "统计行数" },
  { cmd: "sort ", desc: "对输出进行排序" },
  { cmd: "uniq -c", desc: "统计去重计数" },
  { cmd: "awk ", desc: "按列提取或处理文本" },
  { cmd: "sed -n ", desc: "按行过滤或查看文本" },
  { cmd: "xargs ", desc: "将标准输入转为命令行参数" },
  { cmd: "grep -rn ", desc: "递归检索文件内容" },
  { cmd: "find . -maxdepth 3 -name ", desc: "按文件名查找" },
  { cmd: "tar -czvf ", desc: "打包压缩目录" },
  { cmd: "tar -xzvf ", desc: "解压 tar.gz 文件" },
  { cmd: "tar -tf ", desc: "查看 tar 压缩包内容" },
  { cmd: "unzip ", desc: "解压 zip 压缩包" },
  { cmd: "zip -r ", desc: "打包压缩 zip 文件" },
  { cmd: "sha256sum ", desc: "计算文件 SHA256 校验值" },
  { cmd: "md5sum ", desc: "计算文件 MD5 校验值" },
  { cmd: "whoami", desc: "查看当前登录用户" },
  { cmd: "id", desc: "查看 UID/GID 及所属组" },
  { cmd: "sudo -i", desc: "切换为 root 登录 Shell" },
  { cmd: "sudo su -", desc: "以 root 身份切换环境" },
  { cmd: "su - ", desc: "切换系统用户" },
  { cmd: "uname -a", desc: "查看内核与系统架构" },
  { cmd: "cat /etc/os-release", desc: "查看发行版版本" },
  { cmd: "hostname", desc: "查看主机名" },
  { cmd: "hostnamectl", desc: "查看或管理主机名信息" },
  { cmd: "uptime", desc: "查看运行时间与系统负载" },
  { cmd: "date", desc: "查看系统当前时间" },
  { cmd: "timedatectl", desc: "查看时钟与时区状态" },
  { cmd: "who", desc: "查看当前登录终端" },
  { cmd: "w", desc: "查看在线用户及正在执行的命令" },
  { cmd: "last -n 20", desc: "查看最近 20 条登录记录" },
  { cmd: "free -h", desc: "查看内存使用情况" },
  { cmd: "free -m", desc: "以 MB 为单位查看内存" },
  { cmd: "df -h", desc: "查看磁盘挂载与占用" },
  { cmd: "du -sh *", desc: "统计当前目录大小" },
  { cmd: "lsblk", desc: "列出块设备与分区" },
  { cmd: "blkid", desc: "查看块设备 UUID 与文件系统" },
  { cmd: "mount | column -t", desc: "对齐查看当前挂载点" },
  { cmd: "top", desc: "实时查看进程与 CPU 占用" },
  { cmd: "htop", desc: "交互式系统资源监控" },
  { cmd: "ps aux | grep ", desc: "过滤运行中的进程" },
  { cmd: "ps -ef | grep ", desc: "按全格式过滤进程" },
  { cmd: "kill -9 ", desc: "强制终止指定 PID 进程" },
  { cmd: "pkill -f ", desc: "按命令行模式终止进程" },
  { cmd: "pgrep -af ", desc: "按模式检索进程 PID 与命令" },
  { cmd: "lsof -i :", desc: "查看端口占用详情" },
  { cmd: "vmstat 1 5", desc: "采样 CPU/内存/IO 状态" },
  { cmd: "iostat -xz 1", desc: "采样磁盘 IO 延迟" },
  { cmd: "dmesg -T | tail -n 50", desc: "查看最近内核日志" },
  { cmd: "lsmod", desc: "列出已加载内核模块" },
  { cmd: "sysctl -a | grep ", desc: "查询内核运行参数" },
  { cmd: "ss -tulpn", desc: "查看监听端口与进程" },
  { cmd: "netstat -tulpn", desc: "查看网络连接与监听" },
  { cmd: "ip addr", desc: "查看网卡与 IP 地址" },
  { cmd: "ip route", desc: "查看系统路由表" },
  { cmd: "ping -c 4 ", desc: "测试网络连通性" },
  { cmd: "ssh ", desc: "发起 SSH 远端连接" },
  { cmd: "scp ", desc: "通过 SSH 复制远端文件" },
  { cmd: "rsync -avz ", desc: "增量同步文件或目录" },
  { cmd: "wget ", desc: "从 URL 下载文件" },
  { cmd: "curl -i ", desc: "发送 HTTP 请求并显示响应头" },
  { cmd: "curl -sS ", desc: "静默发送 HTTP 请求并展示错误" },
  { cmd: "curl -kL ", desc: "忽略证书校验并跟随重定向" },
  { cmd: "nc -zv ", desc: "探测 TCP 端口连通性" },
  { cmd: "telnet ", desc: "测试 TCP 端口连通性" },
  { cmd: "traceroute ", desc: "追踪网络路由跳点" },
  { cmd: "mtr ", desc: "实时网络质量与丢包诊断" },
  { cmd: "dig ", desc: "DNS 解析诊断" },
  { cmd: "nslookup ", desc: "查询域名解析记录" },
  { cmd: "iptables -L -n -v", desc: "查看 iptables 防火墙规则" },
  { cmd: "ufw status verbose", desc: "查看 UFW 防火墙状态" },
  { cmd: "firewall-cmd --list-all", desc: "查看 firewalld 规则" },
  { cmd: "journalctl -xeu ", desc: "查看服务错误日志" },
  { cmd: "journalctl -f -u ", desc: "实时追踪指定服务日志" },
  { cmd: "journalctl -n 100 --no-pager", desc: "查看最近 100 条系统日志" },
  { cmd: "systemctl status ", desc: "检查 systemd 服务状态" },
  { cmd: "systemctl start ", desc: "启动 systemd 服务" },
  { cmd: "systemctl stop ", desc: "停止 systemd 服务" },
  { cmd: "systemctl restart ", desc: "重启 systemd 服务" },
  { cmd: "systemctl enable ", desc: "设置服务开机自启" },
  { cmd: "systemctl is-active ", desc: "检查服务是否处于运行态" },
  { cmd: "systemctl daemon-reload", desc: "重载 systemd 配置" },
  { cmd: "systemctl list-units --failed", desc: "查看异常服务单元" },
  { cmd: "service ", desc: "传统 SysV 服务管理命令" },
  { cmd: "apt update && apt upgrade -y", desc: "更新并升级 APT 软件包" },
  { cmd: "apt install -y ", desc: "使用 APT 安装软件包" },
  { cmd: "yum install -y ", desc: "使用 YUM 安装软件包" },
  { cmd: "dnf install -y ", desc: "使用 DNF 安装软件包" },
  { cmd: "dpkg -l | grep ", desc: "检索已安装 DEB 软件包" },
  { cmd: "rpm -qa | grep ", desc: "检索已安装 RPM 软件包" },
  { cmd: "docker ps -a", desc: "列出所有容器" },
  { cmd: "docker images", desc: "列出本地 Docker 镜像" },
  { cmd: "docker logs -f --tail 100 ", desc: "追踪容器日志输出" },
  { cmd: "docker exec -it ", desc: "进入容器交互终端" },
  { cmd: "docker restart ", desc: "重启指定容器" },
  { cmd: "docker stop ", desc: "停止指定容器" },
  { cmd: "docker start ", desc: "启动已停止容器" },
  { cmd: "docker inspect ", desc: "查看容器或镜像详细元数据" },
  { cmd: "docker stats --no-stream", desc: "查看容器实时资源占用" },
  { cmd: "docker compose ps", desc: "查看 Compose 服务状态" },
  { cmd: "docker compose up -d", desc: "后台启动 Compose 服务" },
  { cmd: "docker compose logs -f ", desc: "追踪 Compose 服务日志" },
  { cmd: "docker system df", desc: "查看 Docker 磁盘占用" },
  { cmd: "kubectl get pods -A", desc: "查看全命名空间 Pod" },
  { cmd: "kubectl get svc -A", desc: "查看全命名空间 Service" },
  { cmd: "kubectl get deploy -A", desc: "查看全命名空间 Deployment" },
  { cmd: "kubectl get nodes -o wide", desc: "查看集群节点详情" },
  { cmd: "kubectl get events --sort-by=.lastTimestamp", desc: "按时间查看集群事件" },
  { cmd: "kubectl logs -f ", desc: "追踪 Pod 日志" },
  { cmd: "kubectl describe pod ", desc: "查看 Pod 事件详情" },
  { cmd: "kubectl exec -it ", desc: "进入 Pod 容器" },
  { cmd: "nginx -t", desc: "检查 Nginx 配置语法" },
  { cmd: "nginx -s reload", desc: "平滑重载 Nginx 配置" },
  { cmd: "git status", desc: "查看 Git 工作区状态" },
  { cmd: "git diff", desc: "查看工作区代码差异" },
  { cmd: "git pull", desc: "拉取远端最新提交" },
  { cmd: "git push", desc: "推送本地提交到远端" },
  { cmd: "git branch -a", desc: "列出本地与远端分支" },
  { cmd: "git checkout ", desc: "切换分支或恢复文件" },
  { cmd: "git log --oneline -n 20", desc: "查看最近提交历史" },
  { cmd: "crontab -l", desc: "查看定时任务列表" },
  { cmd: "env", desc: "查看当前环境变量" },
  { cmd: "history | tail -n 30", desc: "查看最近命令历史" },
  { cmd: "exit", desc: "退出当前 Shell 会话" },
];

export function extractActiveCommandPrefix(lineBuf) {
  const parts = String(lineBuf || "").split(/&&|\|\||;|\|/);
  return (parts[parts.length - 1] || "").replace(/^\s+/, "");
}

const REPL_PROMPT_PATTERNS = [
  /^(?:mysql|mariadb)(?:\s+\[[^\]]*\])?>\s*$/i,
  /^\s*->\s*$/,
  /^[a-z0-9_.-]+=[#>-]\s*$/i,
  /^[a-z0-9_.-]+-[#>]\s*$/i,
  /^(?:[\w.-]+:\d+|not connected)(?:\[\d+\])?>\s*$/i,
  /^(?:opt|id|\[host\]|host|node)>\s*$/i,
  /^(?:>>>|\.\.\.|sql>|clickhouse[^)]*:\)|atlas-[^\s>]+>)\s*$/i,
];

export function detectNonShellReplPrompt(promptLine) {
  const trimmed = String(promptLine || "").trim();
  if (!trimmed) return false;
  return REPL_PROMPT_PATTERNS.some((rx) => rx.test(trimmed));
}

export function isNormalShellPrompt(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed || detectNonShellReplPrompt(trimmed)) return false;
  return matchShellPromptCommand(trimmed) === "";
}

const SHELL_PROMPT_EXTRACT_RES = [
  /^(?:\([^)]+\)\s*)?(?:\[[^\]]+@[^\]]+\]|[\w.+-]+@[\w.-]+(?::[^\s$#%❯➜\r\n][^$#%❯➜\r\n]{0,119})?)\s*[$#%❯➜](?:\s+(.*)|\s*)$/,
  /^(?:\([^)]+\)\s*)?(?:bash|zsh|sh|ash|dash|ksh|fish)(?:-[\d.]+)?[$#%](?:\s+(.*)|\s*)$/i,
  /^(?:PS\s+)?[A-Za-z]:\\[^>\r\n]*>(?:\s+(.*)|\s*)$/,
  /^(?:[^\s$#%❯➜]+(?:\s+[^\s$#%❯➜]+){0,3}\s+)?[❯➜](?:\s+(.*)|\s*)$/,
  /^(?:\[[^\]]+\]|[~\/][\w./-]*)\s*[$#%](?:\s+(.*)|\s*)$/,
];

function matchShellPromptCommand(line) {
  const raw = String(line || "").trimStart();
  if (!raw) return null;
  for (const rx of SHELL_PROMPT_EXTRACT_RES) {
    const m = raw.match(rx);
    if (m) return m[1] ?? "";
  }
  return null;
}

const PASSWORD_PROMPT_RE = /(?:\[sudo\]\s*password|'s\s+password|\b(?:enter|current|old|new|retype|confirm|login|root|admin|sudo|ssh|vault|become|db|database|unix|pem|private\s+key)?\s*(?:pass(?:word|phrase|code)|pass\s+phrase|passwd)\b|\benter\s+pin\b|\bpin\s+for\b)/i;
const MFA_PROMPT_RE = /(?:\b(?:verification|auth(?:entication)?|security|sms|2fa|mfa|totp|otp|dynamic|google\s+authenticator)\s*code\b|\b(?:otp|totp|mfa|2fa|passcode)\b|\bduo\s+passcode\b|\b(?:access|api|auth|personal|vault|bearer|secret)\s*(?:token|key)\b|\bsecret\s*(?:access\s*)?key\b|\btoken\s*\(will be hidden\)|\bunlock\s+(?:keychain|vault|keyring)\b)/i;
const CN_PASSWORD_PROMPT_RE = /(?:密码|口令|私钥密码|登录密码|旧密码|新密码|确认密码)(?:\s*[（(\[][^）)\]]{0,24}[）)\]])?\s*[:：?？>]\s*$/;
const CN_MFA_PROMPT_RE = /(?:动态码|动态口令|验证码|短信验证码|双因素验证码|二次认证|令牌|密钥|MFA\s*码)(?:\s*[（(\[][^）)\]]{0,24}[）)\]])?\s*[:：?？>]\s*$/i;
const PROMPT_TERMINATOR_RE = /(?:[:：?？>]|\(will be hidden\)\s*[:：]?)\s*$/i;

export function detectSensitivePrompt(ctx) {
  const active = (
    typeof ctx === "string" ? ctx : (ctx?.cursorPrefixText || ctx?.cursorRowText || "")
  ).trimEnd();
  if (!active) return { sensitive: false, reason: "" };

  // 正常 Shell 提示符（如 root@host:/etc/password#、user@box:~/secret$、PS C:\Users\admin>）及 REPL 提示符直接排除，避免误报
  if (isNormalShellPrompt(active) || detectNonShellReplPrompt(active)) {
    return { sensitive: false, reason: "" };
  }

  // 已在正常 Shell 提示符后输入命令时（例如 curl http: 或 cat a >），不因上一行历史输出含敏感词而误锁
  if (matchShellPromptCommand(active) !== null) {
    return { sensitive: false, reason: "" };
  }

  if (!PROMPT_TERMINATOR_RE.test(active)) {
    return { sensitive: false, reason: "" };
  }

  const prev = typeof ctx === "string" ? "" : String(ctx?.prevRowText || "").trim();
  const combined = prev && active.length <= 28 ? `${prev} ${active}`.trim() : active;

  if (CN_MFA_PROMPT_RE.test(active) || MFA_PROMPT_RE.test(active) || MFA_PROMPT_RE.test(combined)) {
    return { sensitive: true, reason: "prompt", kind: "mfa" };
  }
  if (
    CN_PASSWORD_PROMPT_RE.test(active)
    || PASSWORD_PROMPT_RE.test(active)
    || PASSWORD_PROMPT_RE.test(combined)
  ) {
    return { sensitive: true, reason: "prompt", kind: "password" };
  }
  return { sensitive: false, reason: "" };
}

export function extractCommandFromPromptRow(cursorPrefixText, cursorRowText) {
  const prefix = String(cursorPrefixText ?? "");
  const row = String(cursorRowText ?? prefix);
  if (!prefix || prefix.trimEnd() !== row.trimEnd()) return null;
  if (detectNonShellReplPrompt(prefix) || detectSensitivePrompt(prefix).sensitive) {
    return null;
  }
  return matchShellPromptCommand(prefix);
}

const SENSITIVE_COMMAND_PATTERNS = [
  /(?:^|[;&|]\s*)auth\s+\S/i,
  /\bacl\s+setuser\b.*>\S/i,
  /(?:^|[;&|]\s*)(?:sudo\s+)?(?:passwd|chpasswd|htpasswd|sshpass)\b/i,
  /\b(?:mysql|mariadb|mysqldump)\b.*\s-p\S/i,
  /(?:--password|--passwd|--pass|--token|--api-key|--secret|--auth-token)(?:=|\s+)\S/i,
  /\bredis-cli\b.*\s-a\s+\S/i,
  /\bcurl\b.*\s(?:-u|--user)\s+\S+:\S+/i,
  /authorization:\s*(?:bearer|basic|token)\s+\S/i,
  /(?:^|[\s;&|])(?:export\s+)?(?=[A-Za-z_])[A-Za-z0-9_]*(?:PASS(?:WORD|WD|PHRASE)?|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH)[A-Za-z0-9_]*\s*=\s*\S/i,
  /(?:^|[\s;&|])(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH|SSHPASS|VAULT_TOKEN|AWS_SECRET_ACCESS_KEY)\s*=/i,
  /\b(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|ftp|sftp):\/\/[^/\s:@]+:[^/\s@]+@/i,
  /\b(?:identified\s+by\s+\S|set\s+password\b|(?:alter|create)\s+user\b.*\bpassword\b)/i,
  /\bdocker\s+login\b.*\s-p\s+\S/i,
  /\bvault\s+login\s+(?!-)\S/i,
  /\|\s*(?:sudo\s+-S|chpasswd|passwd\s+--stdin|docker\s+login\b.*--password-stdin)\b/i,
];

export function isMaskedEchoChunk(echoChars, queuedChars = []) {
  if (!echoChars || !/^[*\u2022]+$/.test(echoChars)) return false;
  return queuedChars.some((ch) => ch !== "*" && ch !== "•");
}

export function isSensitiveCommandLine(line) {
  const s = String(line || "");
  if (!s.trim()) return false;
  return SENSITIVE_COMMAND_PATTERNS.some((rx) => rx.test(s));
}

export function getCommandSuggestions(lineBuf, history = [], limit = 6, options = {}) {
  const {
    minLength = 2,
    allowSubstring = false,
    includeCatalog = true,
  } = options;

  if (isSensitiveCommandLine(lineBuf)) return [];

  const active = extractActiveCommandPrefix(lineBuf);
  if (!active || active.trim().length < minLength) return [];
  const qLower = active.toLowerCase();

  const seen = new Set();
  const prefixMatches = [];
  const subMatches = [];

  const pushCandidate = (cmd, desc, source) => {
    const normalized = String(cmd || "").trimStart();
    if (!normalized || seen.has(normalized) || normalized === active) return;
    if (isSensitiveCommandLine(normalized)) return;
    seen.add(normalized);
    const lower = normalized.toLowerCase();
    if (lower.startsWith(qLower)) {
      prefixMatches.push({
        cmd: normalized,
        suffix: normalized.slice(active.length),
        desc,
        source,
      });
    } else if (allowSubstring && active.length >= 2 && lower.includes(qLower)) {
      subMatches.push({
        cmd: normalized,
        suffix: "",
        desc,
        source,
      });
    }
  };

  for (const h of history) {
    if (isSensitiveCommandLine(h)) continue;
    pushCandidate(h, "最近执行记录", "历史");
  }
  if (includeCatalog) {
    for (const item of COMMAND_CATALOG) {
      pushCandidate(item.cmd, item.desc, "常用");
    }
  }

  const sudoMatch = active.match(/^sudo\s+(.+)$/i);
  if (sudoMatch) {
    const inner = sudoMatch[1];
    if (inner.trim().length >= minLength) {
      for (const h of history) {
        if (isSensitiveCommandLine(h)) continue;
        const cleanH = String(h || "").trimStart();
        if (/^sudo\s+/i.test(cleanH)) continue;
        pushCandidate(`sudo ${cleanH}`, "最近执行记录 (sudo)", "历史");
      }
      if (includeCatalog) {
        for (const item of COMMAND_CATALOG) {
          if (/^sudo\s+/i.test(item.cmd)) continue;
          pushCandidate(`sudo ${item.cmd}`, item.desc, "常用");
        }
      }
    }
  }

  return [...prefixMatches, ...subMatches].slice(0, limit);
}

export function advanceCastReplay(cast, targetTime) {
  if (!cast) {
    return { cols: 120, rows: 36, applied: 0, changed: false, rebuilt: false, html: null, plainText: "" };
  }
  const t = Number(targetTime) || 0;
  let rebuilt = false;
  if (!cast._replayBuf || t < (cast._replayTime ?? -1)) {
    cast._replayBuf = new MiniTerminalBuffer(cast.width || 120, cast.height || 36);
    cast._replayIdx = 0;
    cast._replayCols = cast._replayBuf.cols;
    cast._replayRows = cast._replayBuf.rows;
    rebuilt = true;
  }
  const prevIdx = cast._replayIdx;
  const events = cast.events || [];
  while (cast._replayIdx < events.length && events[cast._replayIdx].t <= t) {
    const ev = events[cast._replayIdx];
    if (ev.type === "r") {
      cast._replayCols = ev.cols;
      cast._replayRows = ev.rows;
      cast._replayBuf.resize(ev.cols, ev.rows);
    } else if (ev.type === "o") {
      cast._replayBuf.feed(ev.data);
    }
    cast._replayIdx += 1;
  }
  cast._replayTime = t;
  const changed = rebuilt || cast._replayIdx !== prevIdx;
  return {
    cols: cast._replayCols,
    rows: cast._replayRows,
    applied: cast._replayIdx,
    changed,
    rebuilt,
    html: changed ? cast._replayBuf.renderHtml({ focused: false }) : null,
    plainText: cast._replayBuf.getPlainText(),
  };
}

export function shouldReconnectTerminalOnKeydown({
  key,
  ctrlKey = false,
  metaKey = false,
  altKey = false,
  shiftKey = false,
  repeat = false,
  isComposing = false,
  keyCode = 0,
  defaultPrevented = false,
  status = "",
  currentView = "workbench",
  hasActiveTab = true,
  hasOpenOverlay = false,
  targetIsOtherControl = false,
} = {}) {
  if (defaultPrevented || key !== "Enter") return false;
  if (ctrlKey || metaKey || altKey || shiftKey || repeat) return false;
  if (isComposing || keyCode === 229) return false;
  if (currentView !== "workbench" || !hasActiveTab || hasOpenOverlay || targetIsOtherControl) {
    return false;
  }
  return status === "closed" || status === "error";
}

export function shouldReconnectTerminalOnInput(text, options = {}) {
  if (text !== "\n" && text !== "\r") return false;
  return shouldReconnectTerminalOnKeydown({ ...options, key: "Enter" });
}

export function shouldStartTerminalConnect(rt, { force = false } = {}) {
  if (!rt) return false;
  if (!force && rt.status === "connecting") return false;
  return true;
}

export function shouldOpenAssetTriggerConnect(rt) {
  if (!rt || rt.status === "connecting") return false;
  return !rt.ws || rt.ws.readyState === 2 || rt.ws.readyState === 3;
}

export function detachTerminalSocket(rt) {
  if (!rt?.ws) return false;
  const ws = rt.ws;
  ws.onopen = null;
  ws.onmessage = null;
  ws.onerror = null;
  ws.onclose = null;
  try {
    ws.close();
  } catch (_) {}
  rt.ws = null;
  return true;
}

export function beginTerminalConnect(rt, { preserveHistory = false, force = false } = {}) {
  if (!shouldStartTerminalConnect(rt, { force })) {
    return { started: false, seq: rt?.connectSeq || 0 };
  }
  rt.connectSeq = (rt.connectSeq || 0) + 1;
  const seq = rt.connectSeq;
  detachTerminalSocket(rt);
  rt.status = "connecting";
  rt.tuiMode = false;
  rt.lastErrorShown = false;
  rt.replMode = false;
  rt.forceScrollBottom = true;
  if (preserveHistory) {
    rt.buffer?.prepareForReconnect();
  } else {
    rt.buffer?.clear();
  }
  return { started: true, seq };
}

export function cancelOrDisconnectTerminal(rt) {
  if (!rt || (rt.status !== "open" && rt.status !== "connecting" && !rt.ws)) {
    return { changed: false, wasConnecting: false, message: "" };
  }
  const wasConnecting = rt.status === "connecting";
  rt.connectSeq = (rt.connectSeq || 0) + 1;
  detachTerminalSocket(rt);
  rt.status = "closed";
  rt.tuiMode = false;
  rt.forceScrollBottom = true;
  rt.buffer?.prepareForReconnect();
  const message = wasConnecting
    ? "[SSHWard] 已取消当前建连。按 Enter 键可直接重新连接。"
    : "[SSHWard] 已主动断开终端连接。按 Enter 键可直接重新连接。";
  rt.buffer?.writeSystemLine(message, "warn");
  return { changed: true, wasConnecting, message };
}

export function writeTerminalFatalNotice(rt, message, kind = "err") {
  if (!rt) return;
  rt.lastErrorShown = true;
  rt.tuiMode = false;
  rt.buffer?.prepareForReconnect();
  rt.buffer?.writeSystemLine(message, kind);
}

export function applyTerminalSocketError(
  rt,
  message = "[SSHWARD ERROR] WebSocket 通道异常，请检查网络、凭证认证方式或服务端日志。",
) {
  writeTerminalFatalNotice(rt, message, "err");
}

export function applyTerminalSocketClose(rt, ev) {
  if (!rt) return { reasonSuffix: "" };
  rt.ws = null;
  rt.status = "closed";
  rt.tuiMode = false;
  rt.forceScrollBottom = true;
  rt.buffer?.prepareForReconnect();
  const reasonSuffix = ev && (ev.code !== 1000 || ev.reason)
    ? ` (code=${ev.code}${ev.reason ? `, reason=${ev.reason}` : ""})`
    : "";
  rt.buffer?.writeSystemLine(`[SSHWard] 终端 WebSocket 连接已关闭${reasonSuffix}。按 Enter 键可直接重新连接。`, "warn");
  if (ev && ev.code === 1006 && !rt.lastErrorShown) {
    rt.buffer?.writeSystemLine(
      "[提示] 若服务器拒绝认证，请确认凭证认证方式（Private Key / Password）与目标主机配置匹配。",
      "warn",
    );
  }
  return { reasonSuffix };
}

export function applyTerminalConnectFailure(rt, errMessage) {
  if (!rt) return;
  rt.ws = null;
  rt.status = "error";
  rt.tuiMode = false;
  rt.forceScrollBottom = true;
  rt.buffer?.prepareForReconnect();
  rt.buffer?.writeSystemLine(`[SSHWard] 建连失败: ${errMessage}（按 Enter 键可重试连接）`, "err");
}

export function renderCastFrameHtml(cast, targetTime) {
  const copy = {
    width: cast?.width || 120,
    height: cast?.height || 36,
    events: cast?.events || [],
  };
  return advanceCastReplay(copy, targetTime);
}
