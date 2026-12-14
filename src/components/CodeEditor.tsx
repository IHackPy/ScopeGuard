import React, { useMemo, useRef } from 'react';

interface CodeEditorProps {
  value: string;
  onChange: (value: string) => void;
  format: 'json' | 'yaml' | 'mermaid' | 'markdown';
  hasError?: boolean;
}

interface Token {
  text: string;
  className: string;
}

const JSON_TOKEN_RE =
  /"(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?/g;

function tokenizeJsonLine(line: string): Token[] {
  const tokens: Token[] = [];
  let lastIndex = 0;
  JSON_TOKEN_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = JSON_TOKEN_RE.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ text: line.slice(lastIndex, match.index), className: 'text-slate-300' });
    }
    const full = match[0];
    const colonSuffix = match[1];
    if (colonSuffix) {
      tokens.push({
        text: full.slice(0, full.length - colonSuffix.length),
        className: 'text-sky-300',
      });
      tokens.push({ text: colonSuffix, className: 'text-slate-400' });
    } else if (full.startsWith('"')) {
      tokens.push({ text: full, className: 'text-emerald-300' });
    } else if (full === 'true' || full === 'false' || full === 'null') {
      tokens.push({ text: full, className: 'text-amber-300' });
    } else {
      tokens.push({ text: full, className: 'text-violet-300' });
    }
    lastIndex = JSON_TOKEN_RE.lastIndex;
  }

  if (lastIndex < line.length) {
    tokens.push({ text: line.slice(lastIndex), className: 'text-slate-300' });
  }
  return tokens.length > 0 ? tokens : [{ text: ' ', className: 'text-slate-300' }];
}

function tokenizeYamlValue(val: string): Token[] {
  const trimmed = val.trim();
  if (trimmed === 'true' || trimmed === 'false' || trimmed === 'null' || trimmed === '~') {
    return [{ text: val, className: 'text-amber-300' }];
  }
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return [{ text: val, className: 'text-violet-300' }];
  }
  return [{ text: val, className: 'text-emerald-300' }];
}

function tokenizeYamlLine(line: string): Token[] {
  // Split inline comment safely only when preceded by whitespace or at start
  let commentIdx = -1;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      commentIdx = i;
      break;
    }
  }

  const codePart = commentIdx === -1 ? line : line.slice(0, commentIdx);
  const commentPart = commentIdx === -1 ? '' : line.slice(commentIdx);
  const tokens: Token[] = [];

  const kvMatch = /^(\s*(?:-\s+)?)([A-Za-z0-9_.:/-]+)(\s*:)(.*)$/.exec(codePart);
  if (kvMatch) {
    if (kvMatch[1]) tokens.push({ text: kvMatch[1], className: 'text-cyan-400' });
    tokens.push({ text: kvMatch[2], className: 'text-sky-300' });
    tokens.push({ text: kvMatch[3], className: 'text-slate-400' });
    if (kvMatch[4]) tokens.push(...tokenizeYamlValue(kvMatch[4]));
  } else {
    const listMatch = /^(\s*-\s+)(.*)$/.exec(codePart);
    if (listMatch) {
      tokens.push({ text: listMatch[1], className: 'text-cyan-400' });
      tokens.push(...tokenizeYamlValue(listMatch[2]));
    } else if (codePart) {
      tokens.push({ text: codePart, className: 'text-slate-200' });
    }
  }

  if (commentPart) {
    tokens.push({ text: commentPart, className: 'text-slate-500 italic' });
  }

  return tokens.length > 0 ? tokens : [{ text: ' ', className: 'text-slate-300' }];
}

const MERMAID_TOKEN_RE =
  /(\b(?:flowchart|graph|sequenceDiagram|subgraph|end|participant|actor|LR|TD|TB|RL)\b)|(-->|-.->|==>|---|-->>|->>)|(\|[^|\n]+\|)|("[^"\n]*")/g;

function tokenizeMermaidOrMarkdownLine(line: string): Token[] {
  const trimmed = line.trim();
  if (/^#{1,6}\s/.test(trimmed)) {
    return [{ text: line, className: 'text-sky-300 font-semibold' }];
  }
  if (/^```/.test(trimmed)) {
    return [{ text: line, className: 'text-violet-300' }];
  }
  if (/^%%/.test(trimmed)) {
    return [{ text: line, className: 'text-slate-500 italic' }];
  }

  const tokens: Token[] = [];
  let lastIndex = 0;
  MERMAID_TOKEN_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = MERMAID_TOKEN_RE.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ text: line.slice(lastIndex, match.index), className: 'text-slate-200' });
    }
    if (match[1]) {
      tokens.push({ text: match[0], className: 'text-cyan-400 font-semibold' });
    } else if (match[2]) {
      tokens.push({ text: match[0], className: 'text-amber-300' });
    } else if (match[3]) {
      tokens.push({ text: match[0], className: 'text-emerald-300' });
    } else {
      tokens.push({ text: match[0], className: 'text-sky-200' });
    }
    lastIndex = MERMAID_TOKEN_RE.lastIndex;
  }

  if (lastIndex < line.length) {
    tokens.push({ text: line.slice(lastIndex), className: 'text-slate-200' });
  }
  return tokens.length > 0 ? tokens : [{ text: ' ', className: 'text-slate-300' }];
}

export const CodeEditor: React.FC<CodeEditorProps> = ({
  value,
  onChange,
  format,
  hasError = false,
}) => {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const preRef = useRef<HTMLPreElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);

  const lines = useMemo(() => value.split('\n'), [value]);
  const tokenizedLines = useMemo(
    () =>
      lines.map((line) =>
        format === 'json'
          ? tokenizeJsonLine(line)
          : format === 'yaml'
            ? tokenizeYamlLine(line)
            : tokenizeMermaidOrMarkdownLine(line)
      ),
    [lines, format]
  );

  const handleScroll = () => {
    if (!textareaRef.current) return;
    const { scrollTop, scrollLeft } = textareaRef.current;
    if (preRef.current) {
      preRef.current.scrollTop = scrollTop;
      preRef.current.scrollLeft = scrollLeft;
    }
    if (gutterRef.current) {
      gutterRef.current.scrollTop = scrollTop;
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Tab') {
      e.preventDefault();
      const target = e.currentTarget;
      const start = target.selectionStart;
      const end = target.selectionEnd;
      const nextValue = value.slice(0, start) + '  ' + value.slice(end);
      onChange(nextValue);
      requestAnimationFrame(() => {
        target.selectionStart = target.selectionEnd = start + 2;
      });
    }
  };

  return (
    <div
      className={`relative flex h-full w-full overflow-hidden rounded-lg border bg-slate-950/95 font-mono text-[12.5px] leading-[1.55] transition-colors ${
        hasError
          ? 'border-rose-500/70 ring-1 ring-rose-500/30'
          : 'border-slate-800 focus-within:border-cyan-500/60 focus-within:ring-1 focus-within:ring-cyan-500/20'
      }`}
    >
      {/* Line numbers gutter */}
      <div
        ref={gutterRef}
        aria-hidden="true"
        className="select-none overflow-hidden border-r border-slate-800/80 bg-slate-900/50 px-2.5 py-3 text-right text-[11px] leading-[1.55] text-slate-600"
      >
        {lines.map((_, idx) => (
          <div key={idx} className="h-[19.375px]">
            {idx + 1}
          </div>
        ))}
      </div>

      {/* Overlay container: pure React JSX spans, zero dangerouslySetInnerHTML */}
      <div className="relative flex-1 overflow-hidden">
        <pre
          ref={preRef}
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 m-0 overflow-hidden whitespace-pre p-3 font-mono text-[12.5px] leading-[1.55] text-slate-200"
        >
          {tokenizedLines.map((tokens, lineIdx) => (
            <React.Fragment key={lineIdx}>
              {tokens.map((tok, tokIdx) => (
                <span key={tokIdx} className={tok.className}>
                  {tok.text}
                </span>
              ))}
              {'\n'}
            </React.Fragment>
          ))}
        </pre>
        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onScroll={handleScroll}
          onKeyDown={handleKeyDown}
          wrap="off"
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          autoCorrect="off"
          aria-label="MCP or AI Agent configuration JSON/YAML editor"
          placeholder="Paste mcp.json, AI Agent manifest (JSON/YAML), or OpenAPI spec here..."
          className="relative z-10 h-full w-full resize-none overflow-auto whitespace-pre bg-transparent p-3 font-mono text-[12.5px] leading-[1.55] text-transparent caret-cyan-400 outline-none selection:bg-cyan-500/30"
        />
      </div>
    </div>
  );
};
