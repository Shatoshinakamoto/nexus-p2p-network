// extract.mjs - file type detection and text extraction for the fs-workspace toolkit
// (version 1.1.0, MASTER-TODO section 4, slice H2; guide docs/features/text-extraction-and-search.md).
//
// Purpose: file_info and extract_text (tools.mjs) need to know what a workspace file is and,
// for the formats with an explicit handler, its text: plain text (UTF-8, UTF-16 with a byte
// order mark), HTML, Word (docx), Excel (xlsx), PowerPoint (pptx) and OpenDocument text,
// spreadsheet and presentation files (odt, ods, odp), and simple PDFs (pdf.mjs). Every other format,
// encrypted documents and PDFs without readable text get an explicit error code instead of "plain text" made of bytes.
//
// Inputs / trust boundaries: the file bytes are untrusted. The output is data for a model
// and is marked untrusted by the Go node; it is never parsed as instructions here.
//
// SECURITY controls:
//   - Explicit handlers only, picked from the content (magic bytes, ZIP parts), never from
//     the file name alone; unknown, encrypted or damaged files fail with a fixed code
//     (unsupported_format, encrypted, invalid_format) (CWE-20, spec section 8).
//   - XML: a small scanner that never reads a DTD (documents with <!DOCTYPE or <!ENTITY are
//     refused), expands only the five predefined entities and character references, checks
//     that tags nest, and caps nesting depth, so XXE and entity expansion cannot happen
//     (CWE-611, CWE-776, CWE-674).
//   - Bounded work: file size, decompressed parts (zip.mjs), extracted characters, columns,
//     repeated cells and parts are all capped; scanning is linear (indexOf and single-pass
//     loops, no backtracking regular expressions on file content) (CWE-400, CWE-1333).
//   - Control characters other than tab and newline are removed from extracted text, so it
//     cannot carry terminal escapes into logs or user interfaces (CWE-150).
//
// Dependencies: Node.js built-ins only (TextDecoder); zip.mjs for ZIP-based formats.

import { ToolError } from "./paths.mjs";
import { pdfText } from "./pdf.mjs";
import { ZIP_LIMITS, openZip } from "./zip.mjs";

/** Largest file extract_text and document search read (bytes). */
export const EXTRACT_MAX_FILE_BYTES = 16 * 1024 * 1024;
/** Most characters one extraction produces; longer documents are cut and marked truncated. */
export const MAX_EXTRACT_CHARS = 4 * 1024 * 1024;
/** Bytes looked at to tell text from binary content. */
const SNIFF_BYTES = 8192;
/** Deepest XML nesting accepted. */
const MAX_XML_DEPTH = 256;
/** Spreadsheet columns kept per row (A..ALL). */
const MAX_COLUMNS = 1000;
/** Most parts (sheets, slides) listed with their offsets. */
const MAX_PARTS = 500;
/** Longest part label kept, in code points (sheet names come from the document). */
const MAX_LABEL_CHARS = 64;

/** Media types and formats by extension, for text files and for the "does the name fit" check. */
const BY_EXT = {
  txt: ["text", "text/plain"], md: ["markdown", "text/markdown"], markdown: ["markdown", "text/markdown"],
  html: ["html", "text/html"], htm: ["html", "text/html"], xhtml: ["html", "application/xhtml+xml"],
  csv: ["csv", "text/csv"], tsv: ["tsv", "text/tab-separated-values"], json: ["json", "application/json"],
  xml: ["xml", "application/xml"], svg: ["svg", "image/svg+xml"], yaml: ["yaml", "application/yaml"],
  yml: ["yaml", "application/yaml"], css: ["css", "text/css"], js: ["javascript", "text/javascript"],
  mjs: ["javascript", "text/javascript"], ts: ["typescript", "text/plain"], py: ["python", "text/x-python"],
  go: ["go", "text/x-go"], rs: ["rust", "text/x-rust"], java: ["java", "text/x-java"], c: ["c", "text/x-c"],
  h: ["c", "text/x-c"], cpp: ["cpp", "text/x-c++"], sh: ["shell", "text/x-shellscript"], toml: ["toml", "application/toml"],
  docx: ["docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
  xlsx: ["xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
  pptx: ["pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"],
  odt: ["odt", "application/vnd.oasis.opendocument.text"],
  ods: ["ods", "application/vnd.oasis.opendocument.spreadsheet"],
  odp: ["odp", "application/vnd.oasis.opendocument.presentation"],
  pdf: ["pdf", "application/pdf"], zip: ["zip", "application/zip"], png: ["png", "image/png"],
  jpg: ["jpeg", "image/jpeg"], jpeg: ["jpeg", "image/jpeg"], gif: ["gif", "image/gif"], webp: ["webp", "image/webp"],
  doc: ["ole", "application/x-ole-storage"], xls: ["ole", "application/x-ole-storage"], ppt: ["ole", "application/x-ole-storage"],
  rtf: ["rtf", "application/rtf"], gz: ["gzip", "application/gzip"], epub: ["epub", "application/epub+zip"],
};
const ODF_TYPES = {
  "application/vnd.oasis.opendocument.text": "odt",
  "application/vnd.oasis.opendocument.spreadsheet": "ods",
  "application/vnd.oasis.opendocument.presentation": "odp",
};
/** Formats extract_text has a handler for. */
export const EXTRACTABLE = new Set(["text", "markdown", "html", "csv", "tsv", "json", "xml", "svg", "yaml", "css",
  "javascript", "typescript", "python", "go", "rust", "java", "c", "cpp", "shell", "toml",
  "docx", "xlsx", "pptx", "odt", "ods", "odp"]);
/** Formats document search opens (the ZIP-based ones; text files are searched as text). */
export const DOCUMENT_FORMATS = new Set(["docx", "xlsx", "pptx", "odt", "ods", "odp", "pdf"]);

/** extOf returns the lower-case extension of a path ("" when none). */
export function extOf(path) {
  const base = path.slice(path.lastIndexOf("/") + 1);
  const dot = base.lastIndexOf(".");
  return dot > 0 ? base.slice(dot + 1).toLowerCase() : "";
}

const startsWith = (buf, bytes, at = 0) => buf.length >= at + bytes.length && bytes.every((b, i) => buf[at + i] === b);
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));

/** MAGIC: binary formats recognized by their first bytes (format, media type, kind). */
const MAGIC = [
  [ascii("%PDF-"), 0, "pdf", "application/pdf", "document"],
  [[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], 0, "ole", "application/x-ole-storage", "document"],
  [ascii("{\\rtf"), 0, "rtf", "application/rtf", "document"],
  [[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0, "png", "image/png", "image"],
  [[0xff, 0xd8, 0xff], 0, "jpeg", "image/jpeg", "image"],
  [ascii("GIF87a"), 0, "gif", "image/gif", "image"],
  [ascii("GIF89a"), 0, "gif", "image/gif", "image"],
  [[0x1f, 0x8b], 0, "gzip", "application/gzip", "archive"],
  [[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], 0, "7z", "application/x-7z-compressed", "archive"],
  [ascii("Rar!\x1a\x07"), 0, "rar", "application/vnd.rar", "archive"],
  [[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], 0, "xz", "application/x-xz", "archive"],
  [ascii("BZh"), 0, "bzip2", "application/x-bzip2", "archive", (b) => b[3] >= 0x31 && b[3] <= 0x39],
  [ascii("ustar"), 257, "tar", "application/x-tar", "archive"],
  [[0x7f, 0x45, 0x4c, 0x46], 0, "elf", "application/x-executable", "binary"],
  // "MZ" alone also starts ordinary text, so the PE header it points to must be there too.
  [ascii("MZ"), 0, "pe", "application/vnd.microsoft.portable-executable", "binary",
    (b) => b.length >= 64 && b.readUInt32LE(0x3c) <= b.length - 4 && startsWith(b, ascii("PE\0\0"), b.readUInt32LE(0x3c))],
  [[0x00, 0x61, 0x73, 0x6d], 0, "wasm", "application/wasm", "binary"],
  [ascii("SQLite format 3\0"), 0, "sqlite", "application/vnd.sqlite3", "binary"],
];

/**
 * @typedef {object} Detected
 * @property {string} format short format name (text, html, docx, pdf, zip, binary, ...)
 * @property {string} media_type IANA media type
 * @property {string} kind text | document | archive | image | binary
 * @property {string} [encoding] utf-8, utf-8-bom, utf-16le or utf-16be for text
 * @property {boolean} extractable whether extract_text has a handler for it
 * @property {boolean} [encrypted] true for encrypted documents
 * @property {number} [entries] number of entries of a ZIP file
 * @property {object} [zip] the opened archive (not part of results)
 */

/**
 * detect tells what a file is from its content, using the name only to pick among text
 * formats and to report whether the extension fits.
 *
 * @param {Buffer} head the first bytes of the file (at least SNIFF_BYTES when it is longer)
 * @param {string} path workspace-relative path (for the extension)
 * @param {Buffer | null} whole the whole file when it is at most EXTRACT_MAX_FILE_BYTES, else null
 * @returns {Detected}
 */
export function detect(head, path, whole) {
  const ext = extOf(path);
  for (const [magic, at, format, media_type, kind, also] of MAGIC) {
    if (!startsWith(head, magic, at) || (also && !also(head))) continue;
    const d = { format, media_type, kind, extractable: false };
    // Encrypted OOXML files are an OLE container holding an "EncryptedPackage" stream.
    if (format === "ole" && whole !== null && whole.includes(Buffer.from("EncryptedPackage", "utf16le"))) d.encrypted = true;
    if (format === "pdf" && whole !== null && whole.includes(Buffer.from("/Encrypt"))) d.encrypted = true;
    // pdf.mjs reads simple PDFs; whether a file has text is known only after reading it.
    if (format === "pdf") d.extractable = !d.encrypted;
    return d;
  }
  if (startsWith(head, [0x50, 0x4b, 0x03, 0x04]) || startsWith(head, [0x50, 0x4b, 0x05, 0x06])) return detectZip(whole);
  // Text: a byte order mark, or no NUL byte and valid UTF-8 in the first bytes.
  let encoding = null;
  if (startsWith(head, [0xef, 0xbb, 0xbf])) encoding = "utf-8-bom";
  else if (startsWith(head, [0xff, 0xfe])) encoding = "utf-16le";
  else if (startsWith(head, [0xfe, 0xff])) encoding = "utf-16be";
  else if (!head.subarray(0, SNIFF_BYTES).includes(0) &&
    utf8Prefix(head.subarray(0, SNIFF_BYTES), whole !== null ? whole.length <= SNIFF_BYTES : head.length < SNIFF_BYTES)) encoding = "utf-8";
  if (encoding === null) return { format: "binary", media_type: "application/octet-stream", kind: "binary", extractable: false };
  const byExt = BY_EXT[ext];
  let [format, media_type] = byExt && EXTRACTABLE.has(byExt[0]) && !DOCUMENT_FORMATS.has(byExt[0]) ? byExt : ["text", "text/plain"];
  if (format === "text" && looksLikeHtml(head)) [format, media_type] = ["html", "text/html"];
  return { format, media_type, kind: "text", encoding, extractable: true };
}

/**
 * utf8Prefix reports whether bytes are UTF-8. When they are only the start of the file
 * (complete false), a character cut by the end is allowed (streaming decode), nothing else.
 */
function utf8Prefix(b, complete) {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(b, { stream: !complete });
    return true;
  } catch {
    return false;
  }
}

/** looksLikeHtml: the text starts (after blanks) with <!doctype html or <html. */
function looksLikeHtml(head) {
  const s = head.subarray(0, 512).toString("latin1").trimStart().slice(0, 15).toLowerCase();
  return s.startsWith("<!doctype html") || s.startsWith("<html");
}

/** detectZip tells Office, OpenDocument and EPUB files from other ZIP archives. */
function detectZip(whole) {
  const archive = { format: "zip", media_type: "application/zip", kind: "archive", extractable: false };
  if (whole === null) return archive; // too large to open here: reported as a plain archive
  let zip;
  try {
    zip = openZip(whole, ZIP_LIMITS);
  } catch (e) {
    if (e instanceof ToolError && e.code === "invalid_format") return { ...archive, invalid: true };
    return archive;
  }
  const d = { ...archive, entries: zip.names.length, zip };
  if (zip.has("mimetype")) {
    let mt = "";
    try {
      const b = zip.entry("mimetype").usize <= 128 ? zip.read("mimetype") : null;
      mt = b ? b.toString("latin1").trim() : "";
    } catch {
      mt = "";
    }
    if (ODF_TYPES[mt]) {
      const enc = odfEncrypted(zip);
      return { format: ODF_TYPES[mt], media_type: mt, kind: "document", extractable: !enc, encrypted: enc || undefined, entries: d.entries, zip };
    }
    if (mt === "application/epub+zip") return { format: "epub", media_type: mt, kind: "document", extractable: false, entries: d.entries, zip };
  }
  if (zip.has("[Content_Types].xml")) {
    const enc = zip.encrypted;
    if (zip.has("word/document.xml")) return office("docx", enc, d);
    if (zip.has("xl/workbook.xml")) return office("xlsx", enc, d);
    if (zip.has("ppt/presentation.xml")) return office("pptx", enc, d);
  }
  return d;
}

function office(format, encrypted, d) {
  return { format, media_type: BY_EXT[format][1], kind: "document", extractable: !encrypted, encrypted: encrypted || undefined, entries: d.entries, zip: d.zip };
}

/** odfEncrypted: an OpenDocument manifest lists encryption data for its parts. */
function odfEncrypted(zip) {
  if (zip.encrypted) return true;
  try {
    const m = zip.read("META-INF/manifest.xml");
    return m !== null && m.includes(Buffer.from("encryption-data"));
  } catch {
    return false;
  }
}

/** extensionFits reports whether a file's extension names the detected format (or no known one). */
const NON_TEXT = new Set(["pdf", "zip", "png", "jpeg", "gif", "webp", "ole", "gzip", "rtf", "epub", ...DOCUMENT_FORMATS]);
export function extensionFits(path, det) {
  const known = BY_EXT[extOf(path)];
  if (!known) return true;
  if (det.kind === "text") return !NON_TEXT.has(known[0]);
  return known[0] === det.format;
}

/**
 * Out collects extracted text up to a character cap and records where each part starts.
 */
class Out {
  constructor(cap) {
    this.cap = cap;
    this.chunks = [];
    this.len = 0;
    this.truncated = false;
    this.parts = [];
  }
  /** add appends text; past the cap the rest is dropped and the result marked truncated. */
  add(s) {
    if (this.truncated || s.length === 0) return;
    const room = this.cap - this.len;
    if (s.length > room) {
      s = s.slice(0, room);
      // Never end on half of a surrogate pair.
      const last = s.charCodeAt(s.length - 1);
      if (last >= 0xd800 && last <= 0xdbff) s = s.slice(0, -1);
      this.truncated = true;
    }
    s = clean(s);
    this.chunks.push(s);
    this.len += s.length;
  }
  /**
   * part starts a labelled part (a sheet, a slide) on a new line.
   *
   * SECURITY: labels can hold document text (sheet names): control characters become spaces
   * and the label is cut to MAX_LABEL_CHARS, so it cannot carry terminal escapes or grow the
   * result (CWE-150, CWE-400).
   */
  part(label) {
    if (this.len > 0 && !this.endsWithNewline()) this.add("\n");
    const safe = Array.from(label.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")).slice(0, MAX_LABEL_CHARS).join("");
    if (this.parts.length < MAX_PARTS) this.parts.push({ label: safe, offset: this.len });
  }
  endsWithNewline() {
    const last = this.chunks[this.chunks.length - 1];
    return last !== undefined && last.endsWith("\n");
  }
  get full() {
    return this.truncated || this.len >= this.cap;
  }
}

/**
 * extractText returns the text of a file whose content was checked by detect.
 *
 * @param {Buffer} buf the whole file
 * @param {Detected} det detect's result for it
 * @param {{signal: {aborted: boolean}}} ctx call context (cancellation)
 * @param {number} [cap] most characters
 * @returns {{text: string, parts: Array<{label: string, offset: number}>, truncated: boolean}}
 * @throws {ToolError} unsupported_format, encrypted, invalid_format, resource_exhausted, cancelled
 */
export function extractText(buf, det, ctx, cap = MAX_EXTRACT_CHARS) {
  if (det.encrypted) throw new ToolError("encrypted", "the document is encrypted; this node does not decrypt documents");
  if (det.invalid) throw new ToolError("invalid_format", "the file is not a valid ZIP-based document");
  if (!det.extractable) {
    const what = { ole: "legacy Office files (doc, xls, ppt) are not supported",
      zip: "the file is a ZIP archive, not a document this node reads", epub: "EPUB files are not supported yet",
      binary: "the file is not text" }[det.format] ?? `${det.format} files have no text to extract`;
    throw new ToolError("unsupported_format", what);
  }
  const out = new Out(cap);
  switch (det.format) {
    case "docx":
      docxText(det.zip, out, ctx);
      break;
    case "xlsx":
      xlsxText(det.zip, out, ctx);
      break;
    case "pptx":
      pptxText(det.zip, out, ctx);
      break;
    case "odt":
    case "ods":
    case "odp":
      odfText(det.zip, det.format, out, ctx);
      break;
    case "pdf":
      pdfText(buf, out, ctx);
      break;
    case "html":
      out.add(htmlText(decodeText(buf, det.encoding)));
      break;
    default:
      out.add(decodeText(buf, det.encoding));
  }
  return { text: out.chunks.join(""), parts: out.parts, truncated: out.truncated };
}

/**
 * clean normalizes line ends and removes control characters except tab and newline. Out.add
 * applies it to every piece before counting, so part offsets match the returned text.
 */
function clean(s) {
  // SECURITY: no terminal escapes or other control characters in results (CWE-150).
  return s.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
}

/** decodeText decodes a whole text file; invalid bytes are an error, never guessed. */
export function decodeText(buf, encoding) {
  try {
    switch (encoding) {
      case "utf-8-bom":
        return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(buf);
      case "utf-16le":
        return new TextDecoder("utf-16le", { fatal: true }).decode(buf);
      case "utf-16be":
        return new TextDecoder("utf-16be", { fatal: true }).decode(buf);
      default:
        return new TextDecoder("utf-8", { fatal: true }).decode(buf);
    }
  } catch {
    throw new ToolError("unsupported_format", "the file is not valid text in its encoding");
  }
}

// ---------------------------------------------------------------------------------------
// XML

/** The entities XML predefines; nothing else is ever expanded (CWE-776). */
const XML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'" };
const HTML_ENTITIES = { ...XML_ENTITIES, nbsp: " ", ndash: "–", mdash: "—", hellip: "…", copy: "©",
  reg: "®", trade: "™", laquo: "«", raquo: "»", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”",
  bull: "•", middot: "·", euro: "€", pound: "£", deg: "°", times: "×" };

/** decodeEntities expands character references and the given named entities; others stay as written. */
function decodeEntities(s, named) {
  if (!s.includes("&")) return s;
  return s.replace(/&(#[xX][0-9a-fA-F]{1,6}|#[0-9]{1,7}|[A-Za-z][A-Za-z0-9]{1,7});/g, (m, ref) => {
    if (ref[0] !== "#") return Object.prototype.hasOwnProperty.call(named, ref) ? named[ref] : m;
    const cp = ref[1] === "x" || ref[1] === "X" ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
    const ok = cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd) || (cp >= 0x10000 && cp <= 0x10ffff);
    return ok ? String.fromCodePoint(cp) : "�";
  });
}

/** findTagEnd returns the index of the '>' that ends a tag starting at i, skipping quoted values. */
function findTagEnd(s, i) {
  let q = 0;
  for (; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (q !== 0) {
      if (c === q) q = 0;
    } else if (c === 0x22 || c === 0x27) {
      q = c;
    } else if (c === 0x3e) {
      return i;
    }
  }
  return -1;
}

const isNameEnd = (c) => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x2f || c === 0x3e;

/** tagName returns the qualified name at the start of a tag body. */
function tagName(body) {
  let i = 0;
  while (i < body.length && !isNameEnd(body.charCodeAt(i))) i++;
  return body.slice(0, i);
}

/** localName drops a namespace prefix (w:t -> t). */
const localName = (q) => q.slice(q.indexOf(":") + 1);

/**
 * attr returns the value of one attribute in a tag body, matched by its qualified name or,
 * with anyPrefix, by its local name under any namespace prefix (an unprefixed attribute of
 * that name does not match then: r:id, not id). Single linear pass.
 */
export function attr(body, name, anyPrefix = false) {
  let i = 0;
  while (i < body.length && !isNameEnd(body.charCodeAt(i))) i++; // skip the tag name
  while (i < body.length) {
    while (i < body.length && (body[i] === " " || body[i] === "\t" || body[i] === "\n" || body[i] === "\r")) i++;
    const ns = i;
    while (i < body.length && body[i] !== "=" && !isNameEnd(body.charCodeAt(i))) i++;
    const key = body.slice(ns, i);
    while (i < body.length && (body[i] === " " || body[i] === "\t" || body[i] === "\n" || body[i] === "\r")) i++;
    if (body[i] !== "=") {
      if (i === ns) i++; // a stray character: move on
      continue;
    }
    i++;
    while (i < body.length && (body[i] === " " || body[i] === "\t" || body[i] === "\n" || body[i] === "\r")) i++;
    const q = body[i];
    if (q !== "\"" && q !== "'") return undefined;
    const end = body.indexOf(q, i + 1);
    if (end < 0) return undefined;
    const value = body.slice(i + 1, end);
    i = end + 1;
    if (anyPrefix ? key.includes(":") && localName(key) === name : key === name) return decodeEntities(value, XML_ENTITIES);
  }
  return undefined;
}

/**
 * scanXml walks an XML document and calls h.open(qname, body, selfClosing), h.close(qname)
 * and h.text(decodedText). Tags must nest; a DTD refuses the document.
 *
 * @param {string} s the document
 * @param {{open: Function, close: Function, text: Function, done?: () => boolean}} h handlers
 * @param {{signal: {aborted: boolean}}} ctx
 * @throws {ToolError} invalid_format, cancelled
 */
export function scanXml(s, h, ctx) {
  const bad = () => new ToolError("invalid_format", "a part of the document is not well-formed XML");
  const stack = [];
  let i = s.charCodeAt(0) === 0xfeff ? 1 : 0;
  let steps = 0;
  while (i < s.length) {
    if ((++steps & 0xffff) === 0 && ctx.signal.aborted) throw new ToolError("cancelled", "the call was cancelled");
    if (h.done && h.done()) return;
    const lt = s.indexOf("<", i);
    if (lt < 0) {
      // Text after the root element is not content; an unclosed element is an error.
      if (stack.length > 0) throw bad();
      return;
    }
    if (lt > i && stack.length > 0) h.text(decodeEntities(s.slice(i, lt), XML_ENTITIES));
    if (s.startsWith("<!--", lt)) {
      const end = s.indexOf("-->", lt + 4);
      if (end < 0) throw bad();
      i = end + 3;
      continue;
    }
    if (s.startsWith("<![CDATA[", lt)) {
      const end = s.indexOf("]]>", lt + 9);
      if (end < 0) throw bad();
      if (stack.length > 0) h.text(s.slice(lt + 9, end));
      i = end + 3;
      continue;
    }
    if (s.startsWith("<?", lt)) {
      const end = s.indexOf("?>", lt + 2);
      if (end < 0) throw bad();
      i = end + 2;
      continue;
    }
    // SECURITY: no DTD processing at all; such documents are refused (CWE-611, CWE-776).
    if (s.startsWith("<!", lt)) throw new ToolError("invalid_format", "the document contains a DTD, which this node does not accept");
    const gt = findTagEnd(s, lt + 1);
    if (gt < 0) throw bad();
    let body = s.slice(lt + 1, gt);
    i = gt + 1;
    if (body.charCodeAt(0) === 0x2f) {
      const name = tagName(body.slice(1));
      if (stack.pop() !== name) throw bad();
      h.close(name);
      continue;
    }
    const self = body.endsWith("/");
    if (self) body = body.slice(0, -1);
    const name = tagName(body);
    if (name === "") throw bad();
    h.open(name, body, self);
    if (self) {
      h.close(name);
    } else {
      stack.push(name);
      // SECURITY: bounded nesting (CWE-674).
      if (stack.length > MAX_XML_DEPTH) throw new ToolError("invalid_format", "the document is nested too deeply");
    }
  }
  if (stack.length !== 0) throw bad();
}

/** xmlPart reads and decodes one XML part of a ZIP-based document (UTF-8, or UTF-16 with a BOM). */
function xmlPart(zip, name, required) {
  const b = zip.read(name);
  if (b === null) {
    if (required) throw new ToolError("invalid_format", "the document is missing a required part");
    return null;
  }
  if (startsWith(b, [0xff, 0xfe])) return decodeText(b, "utf-16le");
  if (startsWith(b, [0xfe, 0xff])) return decodeText(b, "utf-16be");
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    throw new ToolError("invalid_format", "a part of the document is not valid UTF-8");
  }
}

/**
 * textWalker returns open/close wrappers that ignore everything inside the named elements
 * (by local name), for example mc:Fallback, which repeats the content of mc:Choice.
 */
function textWalker(skip, handlers) {
  let skipDepth = 0;
  let depth = 0;
  return {
    open(q, body, self) {
      depth++;
      if (skipDepth > 0) return;
      if (skip.has(localName(q))) {
        // A self-closing element ends at once: its close comes at this same depth.
        skipDepth = depth;
        return;
      }
      handlers.open?.(localName(q), body, self, q);
    },
    close(q) {
      if (skipDepth > 0) {
        if (depth === skipDepth) skipDepth = 0;
        depth--;
        return;
      }
      depth--;
      handlers.close?.(localName(q), q);
    },
    text(t) {
      if (skipDepth === 0) handlers.text?.(t);
    },
    done: handlers.done,
  };
}

/** relTargets reads a .rels part: relationship id -> resolved part name inside the archive. */
function relTargets(zip, relsName, baseDir, ctx) {
  const map = new Map();
  const s = xmlPart(zip, relsName, false);
  if (s === null) return map;
  scanXml(s, {
    open(q, body) {
      if (localName(q) !== "Relationship") return;
      const id = attr(body, "Id");
      const target = attr(body, "Target");
      if (id && target && map.size < 10000) map.set(id, resolvePart(baseDir, target));
    },
    close() {},
    text() {},
  }, ctx);
  return map;
}

/** resolvePart resolves a relationship target against a folder inside the archive (lookup only). */
function resolvePart(baseDir, target) {
  const segs = target.startsWith("/") ? [] : baseDir.split("/").filter(Boolean);
  for (const seg of target.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") segs.pop();
    else segs.push(seg);
  }
  return segs.join("/");
}

/** orderedParts lists parts named in a main part through r:id, or the numbered fallback. */
function orderedParts(zip, mainName, relsName, baseDir, element, fallback, ctx) {
  const rels = relTargets(zip, relsName, baseDir, ctx);
  const main = xmlPart(zip, mainName, true);
  const list = [];
  scanXml(main, {
    open(q, body) {
      if (localName(q) !== element || list.length >= 4096) return;
      const target = rels.get(attr(body, "id", true) ?? "");
      if (target && zip.has(target)) list.push({ name: target, title: attr(body, "name") });
    },
    close() {},
    text() {},
  }, ctx);
  if (list.length > 0) return list;
  return zip.names.filter((n) => fallback.test(n))
    .sort((a, b) => Number(a.match(fallback)[1]) - Number(b.match(fallback)[1]))
    .map((name) => ({ name }));
}

/**
 * docxText: the main document, then footnotes and endnotes. Paragraphs are lines; a table row
 * is one line with its cells separated by tabs (paragraphs inside a cell joined by a space).
 * Tracked changes read as accepted: deleted runs (w:del) and moved-away runs (w:moveFrom)
 * are skipped whole, with their tabs and breaks, so no text shows twice or after deletion.
 */
function docxText(zip, out, ctx) {
  for (const [part, label, required] of [["word/document.xml", "document", true], ["word/footnotes.xml", "footnotes", false], ["word/endnotes.xml", "endnotes", false]]) {
    const s = xmlPart(zip, part, required);
    if (s === null) continue;
    out.part(label);
    let inText = false;
    // cells: for each open table row (rows nest with tables), the cells opened so far.
    const cells = [];
    // gap: a paragraph ended inside a cell, so more text of that cell starts with a space.
    let gap = false;
    scanXml(s, textWalker(new Set(["Fallback", "tabs", "instrText", "del", "moveFrom"]), {
      open(n, body, self) {
        if (n === "t") inText = !self;
        else if (n === "tab") out.add("\t");
        else if (n === "br" || n === "cr") out.add("\n");
        else if (n === "tr") cells.push(0);
        else if (n === "tc" && cells.length > 0) {
          if (cells[cells.length - 1]++ > 0) out.add("\t");
          gap = false;
        }
      },
      close(n) {
        if (n === "t") inText = false;
        else if (n === "p") {
          if (cells.length > 0) gap = true;
          else out.add("\n");
        } else if (n === "tr") {
          cells.pop();
          gap = false;
          out.add("\n");
        }
      },
      text(t) {
        if (!inText) return;
        if (gap) out.add(" ");
        gap = false;
        out.add(t);
      },
      done: () => out.full,
    }), ctx);
  }
}

/** columnIndex turns the letters of a cell reference (B7 -> 1) into a zero-based column. */
function columnIndex(ref) {
  let n = 0;
  let i = 0;
  for (; i < ref.length && i < 4; i++) {
    const c = ref.charCodeAt(i);
    if (c < 65 || c > 90) break;
    n = n * 26 + (c - 64);
  }
  return i === 0 ? -1 : n - 1;
}

const cellText = (s) => s.replace(/[\t\n\r]+/g, " ");

/** xlsxText: every sheet in workbook order as tab-separated rows. */
function xlsxText(zip, out, ctx) {
  const shared = [];
  const ss = xmlPart(zip, "xl/sharedStrings.xml", false);
  if (ss !== null) {
    let cur = null;
    let inT = false;
    scanXml(ss, textWalker(new Set(["rPh", "phoneticPr"]), {
      open(n, body, self) {
        if (n === "si") cur = [];
        else if (n === "t") inT = !self;
      },
      close(n) {
        if (n === "t") inT = false;
        else if (n === "si" && cur !== null) {
          if (shared.length < 1000000) shared.push(cur.join(""));
          cur = null;
        }
      },
      text(t) {
        if (inT && cur !== null) cur.push(t);
      },
    }), ctx);
  }
  const sheets = orderedParts(zip, "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl", "sheet", /^xl\/worksheets\/sheet(\d{1,5})\.xml$/, ctx);
  sheets.forEach((sh, idx) => {
    if (out.full) return;
    const s = xmlPart(zip, sh.name, true);
    out.part(`sheet ${sh.title ?? idx + 1}`);
    let row = null;
    let cell = null;
    let inV = false;
    let inT = false;
    scanXml(s, textWalker(new Set(["f", "rPh", "extLst"]), {
      open(n, body, self) {
        if (n === "row") row = [];
        else if (n === "c" && row !== null) {
          cell = { col: columnIndex(attr(body, "r") ?? ""), type: attr(body, "t") ?? "n", v: [] };
          if (cell.col < 0) cell.col = row.length;
        } else if (n === "v") inV = !self;
        else if (n === "t") inT = !self;
      },
      close(n) {
        if (n === "v") inV = false;
        else if (n === "t") inT = false;
        else if (n === "c" && cell !== null && row !== null) {
          const raw = cell.v.join("");
          let val = raw;
          if (cell.type === "s") val = shared[Number.parseInt(raw, 10)] ?? "";
          else if (cell.type === "b") val = raw === "1" ? "TRUE" : "FALSE";
          if (cell.col < MAX_COLUMNS && val !== "") {
            while (row.length < cell.col) row.push("");
            row[cell.col] = cellText(val);
          }
          cell = null;
        } else if (n === "row" && row !== null) {
          if (row.length > 0) out.add(row.join("\t") + "\n");
          row = null;
        }
      },
      text(t) {
        if (cell !== null && (inV || inT)) cell.v.push(t);
      },
      done: () => out.full,
    }), ctx);
  });
}

/** pptxText: every slide in presentation order. */
function pptxText(zip, out, ctx) {
  const slides = orderedParts(zip, "ppt/presentation.xml", "ppt/_rels/presentation.xml.rels", "ppt", "sldId", /^ppt\/slides\/slide(\d{1,5})\.xml$/, ctx);
  slides.forEach((sl, idx) => {
    if (out.full) return;
    const s = xmlPart(zip, sl.name, true);
    out.part(`slide ${idx + 1}`);
    let inText = false;
    scanXml(s, textWalker(new Set(["Fallback"]), {
      open(n, body, self) {
        if (n === "t") inText = !self;
        else if (n === "br") out.add("\n");
      },
      close(n) {
        if (n === "t") inText = false;
        else if (n === "p") out.add("\n");
      },
      text(t) {
        if (inText) out.add(t);
      },
      done: () => out.full,
    }), ctx);
  });
}

/** odfText: the body of content.xml; sheets and slides become parts. */
function odfText(zip, format, out, ctx) {
  const s = xmlPart(zip, "content.xml", true);
  let inBody = false;
  let row = null;
  let cellBuf = null;
  let repeat = 1;
  let slide = 0;
  let para = 0;
  const add = (t) => (cellBuf !== null ? cellBuf.push(t) : out.add(t));
  scanXml(s, textWalker(new Set(["annotation", "note-citation", "tracked-changes"]), {
    open(n, body, self, q) {
      if (q === "office:body") inBody = true;
      if (!inBody) return;
      if (n === "p" || n === "h") para++;
      if (n === "s") add(" ".repeat(Math.min(64, Math.max(1, Number.parseInt(attr(body, "c", true) ?? "1", 10) || 1))));
      else if (n === "tab") add("\t");
      else if (n === "line-break") add("\n");
      else if (format === "ods" && q === "table:table") out.part(`sheet ${attr(body, "name", true) ?? ""}`.trim());
      else if (format === "odp" && q === "draw:page") out.part(`slide ${++slide}`);
      else if (format === "ods" && q === "table:table-row") row = [];
      else if (format === "ods" && q === "table:table-cell" && row !== null) {
        repeat = Math.min(MAX_COLUMNS, Math.max(1, Number.parseInt(attr(body, "number-columns-repeated", true) ?? "1", 10) || 1));
        cellBuf = [];
      }
    },
    close(n, q) {
      if (q === "office:body") inBody = false;
      if (!inBody) return;
      if (format === "ods" && q === "table:table-cell" && row !== null && cellBuf !== null) {
        const v = cellText(cellBuf.join("").trim());
        for (let k = 0; k < repeat && row.length < MAX_COLUMNS; k++) row.push(v);
        cellBuf = null;
      } else if (format === "ods" && q === "table:table-row" && row !== null) {
        while (row.length > 0 && row[row.length - 1] === "") row.pop();
        if (row.length > 0) out.add(row.join("\t") + "\n");
        row = null;
      } else if (n === "p" || n === "h") {
        para = Math.max(0, para - 1);
        add(cellBuf !== null ? " " : "\n");
      }
    },
    text(t) {
      // Only paragraph and heading content is text (whitespace between elements is not).
      if (inBody && para > 0) add(t);
    },
    done: () => out.full,
  }), ctx);
}

// ---------------------------------------------------------------------------------------
// HTML

/** Stands for a space inside <pre> while the text is tidied (a private-use character). */
const PRE_SPACE = "\ue000";
/** Elements whose content is never text for a reader. */
const HTML_SKIP = new Set(["script", "style", "template", "noscript", "iframe", "object", "svg", "math"]);
/** Elements that end a line. */
const HTML_BLOCK = new Set(["p", "div", "br", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6", "section",
  "article", "header", "footer", "nav", "aside", "blockquote", "pre", "hr", "dt", "dd", "title", "form", "main", "figure", "figcaption"]);

/**
 * htmlText returns the readable text of an HTML document: no tags, comments, scripts or
 * styles; block elements end lines, table cells are separated by tabs.
 * @param {string} s the document
 * @returns {string}
 */
export function htmlText(s) {
  const out = [];
  let i = 0;
  let pre = 0;
  const text = (t) => {
    t = decodeEntities(t, HTML_ENTITIES);
    // Inside <pre> spaces are kept; a placeholder protects them from the tidying below.
    out.push(pre > 0 ? t.replace(/ /g, PRE_SPACE) : t.replace(/[ \t\r\n\f]+/g, " "));
  };
  while (i < s.length) {
    const lt = s.indexOf("<", i);
    if (lt < 0) {
      text(s.slice(i));
      break;
    }
    if (lt > i) text(s.slice(i, lt));
    if (s.startsWith("<!--", lt)) {
      const end = s.indexOf("-->", lt + 4);
      i = end < 0 ? s.length : end + 3;
      continue;
    }
    const next = s.charCodeAt(lt + 1);
    const isLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (next === 0x21 || next === 0x3f) {
      const end = s.indexOf(">", lt + 2);
      i = end < 0 ? s.length : end + 1;
      continue;
    }
    const closing = next === 0x2f;
    if (!isLetter(closing ? s.charCodeAt(lt + 2) : next)) {
      out.push("<");
      i = lt + 1;
      continue;
    }
    const gt = findTagEnd(s, lt + 1);
    if (gt < 0) break;
    const name = tagName(s.slice(lt + (closing ? 2 : 1), gt)).toLowerCase();
    i = gt + 1;
    if (!closing && HTML_SKIP.has(name) && !s.slice(lt, gt).endsWith("/")) {
      // Skip to the matching end tag (the name is from the fixed list, so the pattern is fixed).
      const re = new RegExp(`</${name}\\s*>`, "ig");
      re.lastIndex = i;
      const m = re.exec(s);
      i = m ? m.index + m[0].length : s.length;
      continue;
    }
    if (name === "pre") pre = Math.max(0, pre + (closing ? -1 : 1));
    if (name === "td" || name === "th") out.push(closing ? "" : "\t");
    else if (HTML_BLOCK.has(name)) out.push("\n");
  }
  // Tidy: no spaces around line ends, at most one blank line in a row, no leading tab per line.
  return out.join("").replace(/[ \t]+\n/g, "\n").replace(/\n[ ]+/g, "\n").replace(/\n\t/g, "\n").replace(/\n{3,}/g, "\n\n").trim()
    .replaceAll(PRE_SPACE, " ") + "\n";
}
