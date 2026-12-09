import React, { useRef } from 'react';

interface CodeEditorProps {
  value: string;
  onChange: (value: string) => void;
  format: 'json' | 'yaml';
  hasError?: boolean;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function highlightJsonLine(line: string): string {
  const escaped = escapeHtml(line);
  // Highlight JSON keys, strings, booleans/null, numbers, and punctuation
  return escaped.replace(
    /(&quot;|")(\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*(&quot;|")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?/g,
    (match, _q1, _body, _q2, colon, boolOrNull) => {
      if (colon) {
        return `<span class="text-sky-300">${match.slice(0, -colon.length)}</span><span class="text-slate-400">${colon}</span>`;
      }
      if (match.startsWith('"') || match.startsWith('&quot;')) {
        return `<span class="text-emerald-300">${match}</span>`;
      }
      if (boolOrNull) {
        return `<span class="text-amber-300">${match}</span>`;
      }
      return `<span class="text-violet-300">${match}</span>`;
    }
  );
}

function highlightYamlLine(line: string): string {
  const escaped = escapeHtml(line);
  const commentIdx = escaped.indexOf('#');
  let codePart = escaped;
  let commentPart = '';
  if (commentIdx !== -1 && (commentIdx === 0 || /\s/.test(escaped[commentIdx - 1]))) {
    codePart = escaped.slice(0, commentIdx);
    commentPart = `<span class="text-slate-500 italic">${escaped.slice(commentIdx)}</span>`;
  }

  const highlighted = codePart.replace(
    /^(\s*(?:-\s+)?)([A-Za-z0-9_.:/-]+)(\s*:)(.*)$/,
    (_full, indent, key, colon, rest) => {
      const coloredRest = rest.replace(
        /(".*?"|'.*?')|\b(true|false|null)\b/g,
        (m: string, strLit: string, boolLit: string) => {
          if (strLit) return `<span class="text-emerald-300">${strLit}</span>`;
          if (boolLit) return `<span class="text-amber-300">${boolLit}</span>`;
          return m;
        }
      );
      return `<span class="text-slate-400">${indent}</span><span class="text-sky-300">${key}</span><span class="text-slate-400">${colon}</span><span class="text-emerald-200">${coloredRest}</span>`;
    }
  );

  // If line is a list item value (e.g., `  - "*"` or `  - value`)
  if (highlighted === codePart) {
    const listFormatted = codePart.replace(
      /^(\s*-\s+)(.*)$/,
      (_full, dash, val) => `<span class="text-cyan-400">${dash}</span><span class="text-emerald-300">${val}</span>`
    );
    return listFormatted + commentPart;
  }

  return highlighted + commentPart;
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

  const lines = value.split('\n');
  const highlightedHtml = lines
    .map((line) => (format === 'json' ? highlightJsonLine(line) : highlightYamlLine(line)) || ' ')
    .join('\n');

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

      {/* Overlay container */}
      <div className="relative flex-1 overflow-hidden">
        <pre
          ref={preRef}
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 m-0 overflow-hidden whitespace-pre p-3 font-mono text-[12.5px] leading-[1.55] text-slate-200"
          dangerouslySetInnerHTML={{ __html: highlightedHtml + '\n' }}
        />
        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onScroll={handleScroll}
          onKeyDown={handleKeyDown}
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
