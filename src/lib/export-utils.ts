import type {
  ThreatModelResult,
  MitigationResult,
  DfdResult,
  SafetyMetric,
} from "@/lib/stride-engine";

export type ExportFormat = "xlsx" | "json";

const FORMULA_TRIGGER_RE = /^\s*[=+\-@]|^[\t\r]/;

function neutralizeFormulaInjection(s: string): string {
  return FORMULA_TRIGGER_RE.test(s) ? `'${s}` : s;
}

function sanitizeDownloadFilename(name: string, fallback: string): string {
  const cleaned = name.replace(/[/\\:*?"<>|\x00-\x1F]+/g, "_").trim();
  return cleaned || fallback;
}

const csvEscape = (v: unknown): string => {
  const s = neutralizeFormulaInjection(String(v ?? ""));
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
};

const markdownEscape = (v: unknown): string =>
  String(v ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");

export function threatsToMarkdown(result: ThreatModelResult): string {
  const header = `# Threat Lens Threat Model\n\n**Generated:** ${new Date().toISOString()}\n\n## Executive Summary\n\n${result.summary}\n`;
  const patterns = result.detectedPatterns.length
    ? `\n## Detected Architectural Patterns\n\n${result.detectedPatterns
        .map((p) => `- ${p}`)
        .join("\n")}\n`
    : "";
  const notes = result.architectureNotes
    ? `\n## Architecture Notes\n\n${result.architectureNotes}\n`
    : "";

  const cols = [
    "ID",
    "STRIDE",
    "Threat",
    "Component",
    "Description",
    "MITRE ATT&CK",
    "Risk",
  ];
  const sep = cols.map(() => "---").join(" | ");
  const head = cols.join(" | ");
  const rows = result.threats
    .map((t) =>
      [
        t.id,
        t.strideCategory,
        markdownEscape(t.threat),
        markdownEscape(t.component),
        markdownEscape(t.description),
        markdownEscape((t.mitreAttack ?? []).join(", ")),
        t.risk,
      ].join(" | ")
    )
    .join("\n");

  const table = `## Threats\n\n| ${head} |\n| ${sep} |\n${rows
    .split("\n")
    .map((r) => `| ${r} |`)
    .join("\n")}\n`;

  return `${header}${patterns}${table}${notes}`;
}

export function threatsToCSV(result: ThreatModelResult): string {
  const header = [
    "ID",
    "STRIDE Category",
    "Threat",
    "Component",
    "Description",
    "MITRE ATT&CK",
    "Risk",
  ].join(",");
  const rows = result.threats.map((t) =>
    [
      csvEscape(t.id),
      csvEscape(t.strideCategory),
      csvEscape(t.threat),
      csvEscape(t.component),
      csvEscape(t.description),
      csvEscape((t.mitreAttack ?? []).join("; ")),
      csvEscape(t.risk),
    ].join(",")
  );
  return [header, ...rows].join("\n");
}

export function mitigationsToMarkdown(result: MitigationResult): string {
  const head = ["Threat", "Mitigation", "Priority", "OWASP Reference"].join(
    " | "
  );
  const sep = ["---", "---", "---", "---"].join(" | ");
  const rows = result.mitigations
    .map((m) =>
      [
        markdownEscape(m.threat),
        markdownEscape(m.mitigation),
        m.priority,
        markdownEscape(m.owaspReference ?? ""),
      ].join(" | ")
    )
    .join("\n");
  const checklist = result.hardeningChecklist.length
    ? `\n## Hardening Checklist\n\n${result.hardeningChecklist
        .map((c, i) => `${i + 1}. ${c}`)
        .join("\n")}\n`
    : "";
  return `# Mitigations\n\n## Countermeasures\n\n| ${head} |\n| ${sep} |\n${rows
    .split("\n")
    .map((r) => `| ${r} |`)
    .join("\n")}\n${checklist}`;
}

export function mitigationsToCSV(result: MitigationResult): string {
  const header = [
    "Threat",
    "Mitigation",
    "Priority",
    "OWASP Reference",
  ].join(",");
  const rows = result.mitigations.map((m) =>
    [
      csvEscape(m.threat),
      csvEscape(m.mitigation),
      csvEscape(m.priority),
      csvEscape(m.owaspReference ?? ""),
    ].join(",")
  );
  return [header, ...rows].join("\n");
}

export function dfdToMarkdown(result: DfdResult): string {
  const compHead = ["Component", "Type", "Trust Level", "Threats"].join(" | ");
  const compSep = ["---", "---", "---", "---"].join(" | ");
  const compRows = result.components
    .map((c) =>
      [
        markdownEscape(c.name),
        markdownEscape(c.type),
        markdownEscape(c.trustLevel),
        markdownEscape((c.threatIds ?? []).join(", ") || "--"),
      ].join(" | ")
    )
    .join("\n");

  const flowHead = ["From", "To", "Data Flow"].join(" | ");
  const flowSep = ["---", "---", "---"].join(" | ");
  const flowRows = result.flows
    .map((f) =>
      [
        markdownEscape(f.from),
        markdownEscape(f.to),
        markdownEscape(f.description),
      ].join(" | ")
    )
    .join("\n");

  return `# Data Flow Diagram\n\n## Narrative\n\n${result.narrative}\n\n## Mermaid Source\n\n\`\`\`mermaid\n${result.mermaid}\n\`\`\`\n\n## Components\n\n| ${compHead} |\n| ${compSep} |\n${compRows
    .split("\n")
    .map((r) => `| ${r} |`)
    .join("\n")}\n\n## Data Flows\n\n| ${flowHead} |\n| ${flowSep} |\n${flowRows
    .split("\n")
    .map((r) => `| ${r} |`)
    .join("\n")}\n`;
}

function xmlEsc(v: unknown): string {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function colLetter(n: number): string {
  let s = "";
  for (let c = n + 1; c > 0; ) {
    c--;
    s = String.fromCharCode(65 + (c % 26)) + s;
    c = Math.floor(c / 26);
  }
  return s;
}

function buildSheetXml(
  rows: Record<string, unknown>[],
  sst: string[],
  sstMap: Map<string, number>
): string {
  const addStr = (s: string): number => {
    const existing = sstMap.get(s);
    if (existing !== undefined) return existing;
    const idx = sst.length;
    sst.push(s);
    sstMap.set(s, idx);
    return idx;
  };

  const NS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`;

  if (rows.length === 0) {
    return (
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
      `<worksheet ${NS}><sheetData/></worksheet>`
    );
  }

  const keys = Object.keys(rows[0]);
  const allRows: unknown[][] = [
    keys,
    ...rows.map((r) => keys.map((k) => r[k])),
  ];

  const rowsXml = allRows
    .map((row, ri) => {
      const cells = (row as unknown[])
        .map((val, ci) => {
          const ref = `${colLetter(ci)}${ri + 1}`;
          if (typeof val === "number" && Number.isFinite(val)) {
            return `<c r="${ref}"><v>${val}</v></c>`;
          }
          const idx = addStr(neutralizeFormulaInjection(String(val ?? "")));
          return `<c r="${ref}" t="s"><v>${idx}</v></c>`;
        })
        .join("");
      return `<row r="${ri + 1}">${cells}</row>`;
    })
    .join("");

  return (
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<worksheet ${NS}><sheetData>${rowsXml}</sheetData></worksheet>`
  );
}

const _CRC32: readonly number[] = (() => {
  const t = new Array<number>(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c;
  }
  return t;
})();

function calcCrc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++)
    c = _CRC32[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

interface ZipEntry {
  name: string;
  data: Uint8Array;
}

function buildZip(entries: ZipEntry[]): Uint8Array {
  const enc = new TextEncoder();

  const meta = entries.map((e) => ({
    nb: enc.encode(e.name),
    crc: calcCrc32(e.data),
    sz: e.data.length,
    data: e.data,
  }));

  const LF_FIXED = 30;
  const CD_FIXED = 46;
  const EOCD_SZ = 22;

  let localTotal = 0;
  for (const m of meta) localTotal += LF_FIXED + m.nb.length + m.sz;
  let cdTotal = 0;
  for (const m of meta) cdTotal += CD_FIXED + m.nb.length;

  const ab = new ArrayBuffer(localTotal + cdTotal + EOCD_SZ);
  const u8 = new Uint8Array(ab);
  const dv = new DataView(ab);
  let p = 0;
  const lfOffsets: number[] = [];

  for (const m of meta) {
    lfOffsets.push(p);
    dv.setUint32(p, 0x04034b50, true); p += 4;
    dv.setUint16(p, 20, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint32(p, m.crc, true); p += 4;
    dv.setUint32(p, m.sz, true); p += 4;
    dv.setUint32(p, m.sz, true); p += 4;
    dv.setUint16(p, m.nb.length, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    u8.set(m.nb, p); p += m.nb.length;
    u8.set(m.data, p); p += m.sz;
  }

  const cdStart = p;
  for (let i = 0; i < meta.length; i++) {
    const m = meta[i];
    dv.setUint32(p, 0x02014b50, true); p += 4;
    dv.setUint16(p, 20, true); p += 2;
    dv.setUint16(p, 20, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint32(p, m.crc, true); p += 4;
    dv.setUint32(p, m.sz, true); p += 4;
    dv.setUint32(p, m.sz, true); p += 4;
    dv.setUint16(p, m.nb.length, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint16(p, 0, true); p += 2;
    dv.setUint32(p, 0, true); p += 4;
    dv.setUint32(p, lfOffsets[i], true); p += 4;
    u8.set(m.nb, p); p += m.nb.length;
  }

  const cdSize = p - cdStart;
  dv.setUint32(p, 0x06054b50, true); p += 4;
  dv.setUint16(p, 0, true); p += 2;
  dv.setUint16(p, 0, true); p += 2;
  dv.setUint16(p, meta.length, true); p += 2;
  dv.setUint16(p, meta.length, true); p += 2;
  dv.setUint32(p, cdSize, true); p += 4;
  dv.setUint32(p, cdStart, true); p += 4;
  dv.setUint16(p, 0, true); p += 2;

  return u8;
}

export interface ExcelBundle {
  threatModel?: ThreatModelResult;
  currentControls?: Record<string, string>;
  safetyMetrics?: Record<string, SafetyMetric>;
}

export function buildExcelWorkbook(bundle: ExcelBundle): ArrayBuffer {
  const enc = new TextEncoder();
  const sheets: { name: string; rows: Record<string, unknown>[] }[] = [];

  if (bundle.threatModel && bundle.threatModel.threats.length > 0) {
    const controls = bundle.currentControls ?? {};
    const safetyMap = bundle.safetyMetrics ?? {};
    const rows: Record<string, unknown>[] = bundle.threatModel.threats.map(
      (t, idx) => ({
        "S.No": idx + 1,
        "STRIDE Category": t.strideCategory,
        "Threat Description": t.threat + (t.description ? "\n" + t.description : ""),
        "MITRE ATT\u0026CK Mapping": (t.mitreAttack ?? []).join("; "),
        "Risk Level": t.risk,
        "Existing Controls": controls[t.id] ?? "",
        "Safety Metrics": safetyMap[t.id]
          ? safetyMap[t.id].verdict === "SAFE"
            ? "SAFE"
            : safetyMap[t.id].verdict === "PARTIALLY_SAFE"
            ? "PARTIALLY SAFE"
            : "UNSAFE"
          : "",
      })
    );
    sheets.push({ name: "STRIDE", rows });
  }

  if (sheets.length === 0) {
    sheets.push({ name: "STRIDE", rows: [] });
  }

  const sst: string[] = [];
  const sstMap = new Map<string, number>();
  const sheetXmls = sheets.map((s) => buildSheetXml(s.rows, sst, sstMap));

  const sheetCTs = sheets
    .map(
      (_, i) =>
        `<Override PartName="/xl/worksheets/sheet${i + 1}.xml"` +
        ` ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`
    )
    .join("");

  const contentTypesXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
    `<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
    `<Default Extension="xml"  ContentType="application/xml"/>` +
    `<Override PartName="/xl/workbook.xml"` +
    ` ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
    `<Override PartName="/xl/sharedStrings.xml"` +
    ` ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>` +
    sheetCTs +
    `</Types>`;

  const rootRelsXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1"` +
    ` Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"` +
    ` Target="xl/workbook.xml"/>` +
    `</Relationships>`;

  const sheetEls = sheets
    .map(
      (s, i) =>
        `<sheet name="${xmlEsc(s.name)}" sheetId="${i + 1}" r:id="rId${i + 2}"/>`
    )
    .join("");
  const workbookXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"` +
    ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
    `<sheets>${sheetEls}</sheets>` +
    `</workbook>`;

  const sheetRels = sheets
    .map(
      (_, i) =>
        `<Relationship Id="rId${i + 2}"` +
        ` Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"` +
        ` Target="worksheets/sheet${i + 1}.xml"/>`
    )
    .join("");
  const workbookRelsXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1"` +
    ` Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings"` +
    ` Target="sharedStrings.xml"/>` +
    sheetRels +
    `</Relationships>`;

  const sstItems = sst
    .map((s) => `<si><t xml:space="preserve">${xmlEsc(s)}</t></si>`)
    .join("");
  const sharedStringsXml =
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"` +
    ` count="${sst.length}" uniqueCount="${sst.length}">` +
    sstItems +
    `</sst>`;

  const zipEntries: ZipEntry[] = [
    { name: "[Content_Types].xml", data: enc.encode(contentTypesXml) },
    { name: "_rels/.rels", data: enc.encode(rootRelsXml) },
    { name: "xl/workbook.xml", data: enc.encode(workbookXml) },
    { name: "xl/_rels/workbook.xml.rels", data: enc.encode(workbookRelsXml) },
    { name: "xl/sharedStrings.xml", data: enc.encode(sharedStringsXml) },
    ...sheetXmls.map((xml, i) => ({
      name: `xl/worksheets/sheet${i + 1}.xml`,
      data: enc.encode(xml),
    })),
  ];

  return buildZip(zipEntries).buffer as ArrayBuffer;
}

export function downloadExcel(filename: string, bundle: ExcelBundle) {
  const buf = buildExcelWorkbook(bundle);
  const blob = new Blob([buf], {
    type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = sanitizeDownloadFilename(filename, "threat-lens-export.xlsx");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadText(
  filename: string,
  content: string,
  mime = "text/plain"
) {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = sanitizeDownloadFilename(filename, "threat-lens-export.txt");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
