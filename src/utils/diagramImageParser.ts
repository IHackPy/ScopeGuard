export interface ParsedDiagramFile {
  kind: 'extracted-mermaid' | 'raster-manual' | 'text-passthrough' | 'error';
  mermaidContent?: string;
  sourceLabel?: string;
  imagePreviewUrl?: string;
  errorMessage?: string;
}

const MAX_TEXT_BYTES = 512 * 1024;
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

function sanitizeMermaidLabel(raw: string): string {
  return raw
    .replace(/<[^>]+>/g, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/["`[\]{}()|<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64);
}

function makeNodeId(idx: number, label: string): string {
  const slug = label
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 18);
  return `${slug || 'Node'}_${idx + 1}`;
}

function parseTransformTranslate(el: Element): { tx: number; ty: number } {
  let tx = 0;
  let ty = 0;
  let cur: Element | null = el;
  let hops = 0;
  while (cur && hops < 12) {
    const tr = cur.getAttribute('transform') ?? '';
    const m = /translate\(\s*([+-]?\d+(?:\.\d+)?)(?:[\s,]+([+-]?\d+(?:\.\d+)?))?\s*\)/i.exec(tr);
    if (m) {
      tx += parseFloat(m[1]) || 0;
      ty += parseFloat(m[2] ?? '0') || 0;
    }
    cur = cur.parentElement;
    hops += 1;
  }
  return { tx, ty };
}

/**
 * Safely extracts component labels and connector topology from an SVG diagram
 * using DOMParser('image/svg+xml') without ever attaching SVG nodes to the DOM.
 */
export function parseSvgToMermaid(svgText: string): { mermaid?: string; error?: string } {
  if (svgText.length > MAX_TEXT_BYTES * 2) {
    return { error: 'SVG file exceeds 1 MB client-side parser limit.' };
  }
  const parser = new DOMParser();
  const doc = parser.parseFromString(svgText, 'image/svg+xml');
  if (doc.querySelector('parsererror')) {
    return { error: 'Invalid SVG XML structure.' };
  }

  // Extract visible text nodes with approximate canvas coordinates
  interface RawLabel {
    text: string;
    x: number;
    y: number;
  }
  const rawLabels: RawLabel[] = [];
  const textEls = Array.from(doc.querySelectorAll('text, foreignObject'));

  for (const el of textEls) {
    const content = sanitizeMermaidLabel(el.textContent ?? '');
    if (!content || content.length < 2) continue;
    const { tx, ty } = parseTransformTranslate(el);
    const xAttr = parseFloat(el.getAttribute('x') ?? '0') || 0;
    const yAttr = parseFloat(el.getAttribute('y') ?? '0') || 0;
    rawLabels.push({ text: content, x: xAttr + tx, y: yAttr + ty });
    if (rawLabels.length >= 200) break;
  }

  if (rawLabels.length === 0) {
    return { error: 'No readable <text> component labels found inside SVG.' };
  }

  // Cluster nearby multi-line labels belonging to the same box
  interface ClusteredNode {
    id: string;
    label: string;
    x: number;
    y: number;
  }
  const clusters: ClusteredNode[] = [];
  for (const item of rawLabels) {
    const match = clusters.find(
      (c) => Math.abs(c.x - item.x) < 95 && Math.abs(c.y - item.y) < 30
    );
    if (match) {
      if (!match.label.includes(item.text)) {
        match.label = sanitizeMermaidLabel(`${match.label} ${item.text}`);
      }
    } else {
      clusters.push({
        id: '',
        label: item.text,
        x: item.x,
        y: item.y,
      });
    }
  }

  // Sort left-to-right, top-to-bottom for clean deterministic Mermaid output
  clusters.sort((a, b) => (Math.abs(a.x - b.x) > 60 ? a.x - b.x : a.y - b.y));
  clusters.forEach((c, idx) => {
    c.id = makeNodeId(idx, c.label);
  });

  const edges: Array<{ from: string; to: string }> = [];
  const findNearestNode = (px: number, py: number): ClusteredNode | null => {
    let best: ClusteredNode | null = null;
    let bestDist = Infinity;
    for (const c of clusters) {
      const dist = Math.hypot(c.x - px, c.y - py);
      if (dist < bestDist) {
        bestDist = dist;
        best = c;
      }
    }
    return bestDist < 220 ? best : null;
  };

  // Attempt to match explicit <line> connectors
  for (const ln of Array.from(doc.querySelectorAll('line'))) {
    const { tx, ty } = parseTransformTranslate(ln);
    const x1 = (parseFloat(ln.getAttribute('x1') ?? '0') || 0) + tx;
    const y1 = (parseFloat(ln.getAttribute('y1') ?? '0') || 0) + ty;
    const x2 = (parseFloat(ln.getAttribute('x2') ?? '0') || 0) + tx;
    const y2 = (parseFloat(ln.getAttribute('y2') ?? '0') || 0) + ty;
    const n1 = findNearestNode(x1, y1);
    const n2 = findNearestNode(x2, y2);
    if (n1 && n2 && n1.id !== n2.id) {
      edges.push({ from: n1.id, to: n2.id });
    }
  }

  // Attempt to match <path d="M x1 y1 ... x2 y2"> connectors
  for (const p of Array.from(doc.querySelectorAll('path'))) {
    const d = p.getAttribute('d') ?? '';
    const nums = d.match(/[+-]?\d+(?:\.\d+)?/g);
    if (!nums || nums.length < 4) continue;
    const { tx, ty } = parseTransformTranslate(p);
    const x1 = (parseFloat(nums[0]) || 0) + tx;
    const y1 = (parseFloat(nums[1]) || 0) + ty;
    const x2 = (parseFloat(nums[nums.length - 2]) || 0) + tx;
    const y2 = (parseFloat(nums[nums.length - 1]) || 0) + ty;
    if (Math.hypot(x2 - x1, y2 - y1) < 25) continue;
    const n1 = findNearestNode(x1, y1);
    const n2 = findNearestNode(x2, y2);
    if (n1 && n2 && n1.id !== n2.id) {
      edges.push({ from: n1.id, to: n2.id });
    }
  }

  // Fallback to left-to-right flow inference if SVG used nested/unmatched path coords
  if (edges.length === 0 && clusters.length > 1) {
    for (let i = 0; i < clusters.length - 1; i++) {
      edges.push({ from: clusters[i].id, to: clusters[i + 1].id });
    }
  }

  const lines: string[] = ['flowchart LR'];
  for (const c of clusters) {
    lines.push(`  ${c.id}["${c.label}"]`);
  }
  const seenEdges = new Set<string>();
  for (const e of edges) {
    const key = `${e.from}->${e.to}`;
    if (seenEdges.has(key)) continue;
    seenEdges.add(key);
    lines.push(`  ${e.from} --> ${e.to}`);
  }

  return { mermaid: lines.join('\n') };
}

/**
 * Parses Excalidraw JSON (.excalidraw or embedded PNG metadata) to Mermaid.
 */
export function parseExcalidrawToMermaid(jsonText: string): { mermaid?: string; error?: string } {
  try {
    const parsed = JSON.parse(jsonText) as {
      elements?: Array<{
        id?: string;
        type?: string;
        text?: string;
        containerId?: string | null;
        isDeleted?: boolean;
        startBinding?: { elementId?: string } | null;
        endBinding?: { elementId?: string } | null;
      }>;
    };
    const elements = Array.isArray(parsed.elements) ? parsed.elements.filter((e) => !e.isDeleted) : [];
    if (elements.length === 0) {
      return { error: 'No elements found in Excalidraw diagram.' };
    }

    const containerLabels = new Map<string, string>();
    const standaloneTexts: Array<{ id: string; label: string }> = [];

    for (const el of elements) {
      if (el.type === 'text' && typeof el.text === 'string') {
        const clean = sanitizeMermaidLabel(el.text);
        if (!clean) continue;
        if (el.containerId) {
          const prev = containerLabels.get(el.containerId);
          containerLabels.set(el.containerId, prev ? `${prev} ${clean}` : clean);
        } else if (el.id) {
          standaloneTexts.push({ id: el.id, label: clean });
        }
      }
    }

    const nodeMap = new Map<string, { id: string; label: string }>();
    let idx = 0;
    for (const [elemId, label] of containerLabels.entries()) {
      nodeMap.set(elemId, { id: makeNodeId(idx++, label), label });
    }
    for (const item of standaloneTexts) {
      if (!nodeMap.has(item.id)) {
        nodeMap.set(item.id, { id: makeNodeId(idx++, item.label), label: item.label });
      }
    }

    if (nodeMap.size === 0) {
      return { error: 'No labeled components found in Excalidraw diagram.' };
    }

    const lines: string[] = ['flowchart LR'];
    for (const n of nodeMap.values()) {
      lines.push(`  ${n.id}["${n.label}"]`);
    }

    let edgeCount = 0;
    for (const el of elements) {
      if ((el.type === 'arrow' || el.type === 'line') && el.startBinding?.elementId && el.endBinding?.elementId) {
        const src = nodeMap.get(el.startBinding.elementId);
        const dst = nodeMap.get(el.endBinding.elementId);
        if (src && dst && src.id !== dst.id) {
          lines.push(`  ${src.id} --> ${dst.id}`);
          edgeCount += 1;
        }
      }
    }

    if (edgeCount === 0) {
      const list = Array.from(nodeMap.values());
      for (let i = 0; i < list.length - 1; i++) {
        lines.push(`  ${list[i].id} --> ${list[i + 1].id}`);
      }
    }

    return { mermaid: lines.join('\n') };
  } catch {
    return { error: 'Invalid Excalidraw JSON payload.' };
  }
}

async function decodeDrawioDiagramContent(rawInner: string): Promise<string> {
  const trimmed = rawInner.trim();
  if (trimmed.startsWith('<mxGraphModel')) {
    return trimmed;
  }
  try {
    // Draw.io compresses diagram XML as base64 -> deflate-raw -> URI-encoded XML
    const binStr = atob(trimmed);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    if (typeof DecompressionStream !== 'undefined') {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      await writer.write(bytes);
      await writer.close();
      const outBuf = await new Response(ds.readable).arrayBuffer();
      const decoded = new TextDecoder().decode(outBuf);
      return decodeURIComponent(decoded);
    }
  } catch {
    // Fall back to direct decode
  }
  return trimmed;
}

/**
 * Parses Draw.io (.drawio / mxfile / mxGraphModel XML) into Mermaid flowchart.
 */
export async function parseDrawioToMermaid(xmlText: string): Promise<{ mermaid?: string; error?: string }> {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xmlText, 'text/xml');
  if (doc.querySelector('parsererror')) {
    return { error: 'Invalid Draw.io XML structure.' };
  }

  let graphDoc = doc;
  const diagramEl = doc.querySelector('diagram');
  if (diagramEl && !doc.querySelector('mxCell') && diagramEl.textContent) {
    const innerXml = await decodeDrawioDiagramContent(diagramEl.textContent);
    if (innerXml.includes('<mxGraphModel')) {
      graphDoc = parser.parseFromString(innerXml, 'text/xml');
    }
  }

  const cells = Array.from(graphDoc.querySelectorAll('mxCell'));
  const vertices = new Map<string, { id: string; label: string }>();
  const edges: Array<{ from: string; to: string; label: string }> = [];

  let idx = 0;
  for (const cell of cells) {
    const cellId = cell.getAttribute('id') ?? '';
    const value = sanitizeMermaidLabel(cell.getAttribute('value') ?? '');
    const isVertex = cell.getAttribute('vertex') === '1';
    const isEdge = cell.getAttribute('edge') === '1';

    if (isVertex && cellId && value) {
      vertices.set(cellId, { id: makeNodeId(idx++, value), label: value });
    } else if (isEdge) {
      const source = cell.getAttribute('source') ?? '';
      const target = cell.getAttribute('target') ?? '';
      if (source && target) {
        edges.push({ from: source, to: target, label: value });
      }
    }
  }

  if (vertices.size === 0) {
    return { error: 'No labeled components found in Draw.io diagram.' };
  }

  const lines: string[] = ['flowchart LR'];
  for (const v of vertices.values()) {
    lines.push(`  ${v.id}["${v.label}"]`);
  }
  for (const e of edges) {
    const src = vertices.get(e.from);
    const dst = vertices.get(e.to);
    if (src && dst && src.id !== dst.id) {
      lines.push(e.label ? `  ${src.id} -->|${e.label}| ${dst.id}` : `  ${src.id} --> ${dst.id}`);
    }
  }

  return { mermaid: lines.join('\n') };
}

/**
 * Inspects PNG binary chunks (tEXt / iTXt / zTXt) for embedded Draw.io or Excalidraw payloads.
 */
async function extractPngTextChunks(buf: ArrayBuffer): Promise<Array<{ key: string; text: string }>> {
  const bytes = new Uint8Array(buf);
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length < 16 || !sig.every((b, i) => bytes[i] === b)) {
    return [];
  }

  const chunks: Array<{ key: string; text: string }> = [];
  const view = new DataView(buf);
  const decoder = new TextDecoder('utf-8', { fatal: false });
  let offset = 8;

  while (offset + 12 <= bytes.length && chunks.length < 40) {
    const length = view.getUint32(offset, false);
    const type = String.fromCharCode(
      bytes[offset + 4],
      bytes[offset + 5],
      bytes[offset + 6],
      bytes[offset + 7]
    );
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length || length > MAX_IMAGE_BYTES) break;

    if (type === 'tEXt') {
      const raw = bytes.slice(dataStart, dataEnd);
      const nul = raw.indexOf(0);
      if (nul > 0) {
        const key = decoder.decode(raw.slice(0, nul));
        const text = decoder.decode(raw.slice(nul + 1));
        chunks.push({ key, text });
      }
    } else if (type === 'iTXt') {
      const raw = bytes.slice(dataStart, dataEnd);
      const nul1 = raw.indexOf(0);
      if (nul1 > 0 && nul1 + 3 < raw.length) {
        const key = decoder.decode(raw.slice(0, nul1));
        const compFlag = raw[nul1 + 1];
        // Skip language tag + translated keyword (2 more NULs)
        let pos = nul1 + 3;
        const nul2 = raw.indexOf(0, pos);
        const nul3 = nul2 >= 0 ? raw.indexOf(0, nul2 + 1) : -1;
        if (nul3 >= 0) {
          const payload = raw.slice(nul3 + 1);
          if (compFlag === 0) {
            chunks.push({ key, text: decoder.decode(payload) });
          } else if (compFlag === 1 && typeof DecompressionStream !== 'undefined') {
            try {
              const ds = new DecompressionStream('deflate');
              const writer = ds.writable.getWriter();
              await writer.write(payload);
              await writer.close();
              const out = await new Response(ds.readable).arrayBuffer();
              chunks.push({ key, text: new TextDecoder().decode(out) });
            } catch {
              // Ignore malformed compressed chunk
            }
          }
        }
      }
    } else if (type === 'zTXt') {
      const raw = bytes.slice(dataStart, dataEnd);
      const nul = raw.indexOf(0);
      if (nul > 0 && nul + 2 < raw.length && typeof DecompressionStream !== 'undefined') {
        const key = decoder.decode(raw.slice(0, nul));
        const payload = raw.slice(nul + 2);
        try {
          const ds = new DecompressionStream('deflate');
          const writer = ds.writable.getWriter();
          await writer.write(payload);
          await writer.close();
          const out = await new Response(ds.readable).arrayBuffer();
          chunks.push({ key, text: new TextDecoder().decode(out) });
        } catch {
          // Ignore malformed chunk
        }
      }
    } else if (type === 'IEND') {
      break;
    }

    offset = dataEnd + 4;
  }

  return chunks;
}

export async function parseUploadedArchitectureFile(file: File): Promise<ParsedDiagramFile> {
  const lowerName = file.name.toLowerCase();
  const isImageMime = file.type.startsWith('image/') || /\.(png|jpe?g|webp|gif|bmp|svg)$/i.test(lowerName);

  if (isImageMime && !lowerName.endsWith('.svg') && file.type !== 'image/svg+xml') {
    if (file.size > MAX_IMAGE_BYTES) {
      return {
        kind: 'error',
        errorMessage: `Image "${file.name}" exceeds the 5 MB client-side analysis limit.`,
      };
    }

    const previewUrl = URL.createObjectURL(file);

    // Check PNG embedded Draw.io / Excalidraw metadata first
    if (lowerName.endsWith('.png') || file.type === 'image/png') {
      const buf = await file.arrayBuffer();
      const chunks = await extractPngTextChunks(buf);

      const mxChunk = chunks.find(
        (c) => c.key === 'mxfile' || c.text.includes('<mxfile') || c.text.includes('<mxGraphModel')
      );
      if (mxChunk) {
        const decodedXml = mxChunk.text.startsWith('%3C')
          ? decodeURIComponent(mxChunk.text)
          : mxChunk.text;
        const res = await parseDrawioToMermaid(decodedXml);
        if (res.mermaid) {
          return {
            kind: 'extracted-mermaid',
            mermaidContent: res.mermaid,
            sourceLabel: 'Draw.io PNG Embedded Diagram',
            imagePreviewUrl: previewUrl,
          };
        }
      }

      const exChunk = chunks.find(
        (c) => c.key === 'application/vnd.excalidraw+json' || c.text.includes('"excalidraw"')
      );
      if (exChunk) {
        const res = parseExcalidrawToMermaid(exChunk.text);
        if (res.mermaid) {
          return {
            kind: 'extracted-mermaid',
            mermaidContent: res.mermaid,
            sourceLabel: 'Excalidraw PNG Embedded Diagram',
            imagePreviewUrl: previewUrl,
          };
        }
      }
    }

    return {
      kind: 'raster-manual',
      imagePreviewUrl: previewUrl,
      sourceLabel: `Uploaded Raster Diagram (${file.type || 'Image'})`,
    };
  }

  // Text / SVG / Draw.io / Excalidraw
  if (file.size > MAX_TEXT_BYTES) {
    return {
      kind: 'error',
      errorMessage: `File "${file.name}" exceeds the 512 KB client-side analysis limit.`,
    };
  }

  const text = await file.text();

  if (lowerName.endsWith('.svg') || file.type === 'image/svg+xml' || /^\s*<(?:svg|\?xml[^>]*>[\s\S]*<svg)/i.test(text)) {
    const res = parseSvgToMermaid(text);
    if (res.mermaid) {
      return {
        kind: 'extracted-mermaid',
        mermaidContent: res.mermaid,
        sourceLabel: 'SVG Vector Diagram (Extracted)',
      };
    }
    return { kind: 'error', errorMessage: res.error ?? 'Could not extract SVG components.' };
  }

  if (lowerName.endsWith('.excalidraw') || text.includes('"type":"excalidraw"') || text.includes('"type": "excalidraw"')) {
    const res = parseExcalidrawToMermaid(text);
    if (res.mermaid) {
      return {
        kind: 'extracted-mermaid',
        mermaidContent: res.mermaid,
        sourceLabel: 'Excalidraw Diagram (Extracted)',
      };
    }
  }

  if (lowerName.endsWith('.drawio') || text.includes('<mxfile') || text.includes('<mxGraphModel')) {
    const res = await parseDrawioToMermaid(text);
    if (res.mermaid) {
      return {
        kind: 'extracted-mermaid',
        mermaidContent: res.mermaid,
        sourceLabel: 'Draw.io XML Diagram (Extracted)',
      };
    }
  }

  return {
    kind: 'text-passthrough',
    mermaidContent: text,
  };
}
