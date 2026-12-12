export type AcceptedFormat =
  | "PDF"
  | "PNG"
  | "JPEG"
  | "WEBP"
  | "DOCX"
  | "XLSX"
  | "CSV"
  | "TXT";

export interface ItemValidationRules {
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages?: number | null;
  pdfMaxPages?: number | null;
  imageMinWidthPx?: number | null;
  imageMinHeightPx?: number | null;
  allowMultipleFiles?: boolean;
}

export interface PreflightDetails {
  detectedFormat: AcceptedFormat | "UNKNOWN";
  sizeBytes: number;
  pdfPageCount?: number;
  isEncryptedPdf?: boolean;
  imageWidth?: number;
  imageHeight?: number;
}

export interface PreflightResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  details: PreflightDetails;
}

const FORMAT_EXTENSIONS: Record<AcceptedFormat, string[]> = {
  PDF: [".pdf"],
  PNG: [".png"],
  JPEG: [".jpg", ".jpeg"],
  WEBP: [".webp"],
  DOCX: [".docx"],
  XLSX: [".xlsx"],
  CSV: [".csv"],
  TXT: [".txt"],
};

function hasPrefix(bytes: Uint8Array, prefix: number[]): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function isMostlyPrintableText(bytes: Uint8Array): boolean {
  const sampleLen = Math.min(bytes.length, 4096);
  if (sampleLen === 0) return false;
  let controlCount = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i]!;
    // Allow tab (9), LF (10), CR (13), and printable ASCII / UTF-8 high bytes
    if (b === 0) return false; // NUL byte indicates binary
    if (b < 32 && b !== 9 && b !== 10 && b !== 13) {
      controlCount++;
    }
  }
  return controlCount / sampleLen < 0.05;
}

export function detectFormatFromBytes(
  headerBytes: Uint8Array,
  fileName: string
): AcceptedFormat | "UNKNOWN" {
  const lower = fileName.toLowerCase();

  // PDF: %PDF-
  if (hasPrefix(headerBytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return "PDF";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (hasPrefix(headerBytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return "PNG";
  }
  // JPEG: FF D8 FF
  if (hasPrefix(headerBytes, [0xff, 0xd8, 0xff])) {
    return "JPEG";
  }
  // WEBP: RIFF....WEBP
  if (
    headerBytes.length >= 12 &&
    hasPrefix(headerBytes, [0x52, 0x49, 0x46, 0x46]) &&
    headerBytes[8] === 0x57 &&
    headerBytes[9] === 0x45 &&
    headerBytes[10] === 0x42 &&
    headerBytes[11] === 0x50
  ) {
    return "WEBP";
  }
  // ZIP-based Office formats (PK\x03\x04)
  if (hasPrefix(headerBytes, [0x50, 0x4b, 0x03, 0x04])) {
    if (lower.endsWith(".docx")) return "DOCX";
    if (lower.endsWith(".xlsx")) return "XLSX";
    return "UNKNOWN";
  }
  // Text-based formats
  if (isMostlyPrintableText(headerBytes)) {
    if (lower.endsWith(".csv")) return "CSV";
    if (lower.endsWith(".txt")) return "TXT";
  }

  return "UNKNOWN";
}

function inspectPdfStructure(bytes: Uint8Array): {
  pageCount: number;
  isEncrypted: boolean;
  hasEof: boolean;
} {
  // Decode as latin1 to preserve byte offsets without UTF-8 errors
  const decoder = new TextDecoder("latin1");
  const text = decoder.decode(bytes);
  const isEncrypted = /\/Encrypt\b/.test(text);
  const hasEof = text.includes("%%EOF");

  // Count /Type /Page (excluding /Type /Pages)
  const pageMatches = text.match(/\/Type\s*\/Page(?!s)\b/g);
  const pageCount = pageMatches ? pageMatches.length : 0;

  return { pageCount, isEncrypted, hasEof };
}

async function getImageDimensions(
  file: File
): Promise<{ width: number; height: number } | null> {
  if (typeof createImageBitmap === "function") {
    try {
      const bitmap = await createImageBitmap(file);
      const dims = { width: bitmap.width, height: bitmap.height };
      bitmap.close();
      return dims;
    } catch {
      return null;
    }
  }
  return null;
}

export async function runLocalPreFlightValidation(
  file: File,
  rules: ItemValidationRules
): Promise<PreflightResult> {
  const errors: string[] = [];
  const warnings: string[] = [];
  const sizeBytes = file.size;

  if (sizeBytes === 0) {
    return {
      valid: false,
      errors: ["File is empty (0 bytes)."],
      warnings: [],
      details: { detectedFormat: "UNKNOWN", sizeBytes: 0 },
    };
  }

  const maxBytes = (rules.maxFileSizeMb || 25) * 1024 * 1024;
  if (sizeBytes > maxBytes) {
    errors.push(
      `File size (${(sizeBytes / (1024 * 1024)).toFixed(2)} MB) exceeds maximum allowed ${rules.maxFileSizeMb} MB.`
    );
  }

  const headerSlice = new Uint8Array(await file.slice(0, 4096).arrayBuffer());
  const detectedFormat = detectFormatFromBytes(headerSlice, file.name);

  if (detectedFormat === "UNKNOWN") {
    errors.push(
      "File signature (magic bytes) does not match any supported compliance document format."
    );
  } else if (!rules.acceptedFormats.includes(detectedFormat)) {
    errors.push(
      `Detected format ${detectedFormat} is not accepted for this item. Accepted: ${rules.acceptedFormats.join(", ")}.`
    );
  } else {
    const lowerName = file.name.toLowerCase();
    const validExts = FORMAT_EXTENSIONS[detectedFormat];
    if (!validExts.some((ext) => lowerName.endsWith(ext))) {
      warnings.push(
        `File extension does not match detected ${detectedFormat} magic bytes.`
      );
    }
  }

  const details: PreflightDetails = {
    detectedFormat,
    sizeBytes,
  };

  if (detectedFormat === "PDF") {
    const fullBytes = new Uint8Array(await file.arrayBuffer());
    const pdfInfo = inspectPdfStructure(fullBytes);
    details.pdfPageCount = pdfInfo.pageCount;
    details.isEncryptedPdf = pdfInfo.isEncrypted;

    if (!pdfInfo.hasEof) {
      warnings.push("PDF is missing %%EOF marker; file may be truncated.");
    }
    if (pdfInfo.isEncrypted) {
      errors.push(
        "Password-protected or encrypted PDFs are not permitted. Please upload an unlocked PDF."
      );
    }
    if (
      typeof rules.pdfMinPages === "number" &&
      pdfInfo.pageCount < rules.pdfMinPages
    ) {
      errors.push(
        `PDF has ${pdfInfo.pageCount} page(s), but at least ${rules.pdfMinPages} page(s) are required.`
      );
    }
    if (
      typeof rules.pdfMaxPages === "number" &&
      pdfInfo.pageCount > rules.pdfMaxPages
    ) {
      errors.push(
        `PDF has ${pdfInfo.pageCount} page(s), exceeding the maximum of ${rules.pdfMaxPages} page(s).`
      );
    }
  }

  if (
    detectedFormat === "PNG" ||
    detectedFormat === "JPEG" ||
    detectedFormat === "WEBP"
  ) {
    const dims = await getImageDimensions(file);
    if (!dims) {
      errors.push("Unable to decode image dimensions; file may be corrupted.");
    } else {
      details.imageWidth = dims.width;
      details.imageHeight = dims.height;
      if (
        typeof rules.imageMinWidthPx === "number" &&
        dims.width < rules.imageMinWidthPx
      ) {
        errors.push(
          `Image width (${dims.width}px) is below minimum required ${rules.imageMinWidthPx}px.`
        );
      }
      if (
        typeof rules.imageMinHeightPx === "number" &&
        dims.height < rules.imageMinHeightPx
      ) {
        errors.push(
          `Image height (${dims.height}px) is below minimum required ${rules.imageMinHeightPx}px.`
        );
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    details,
  };
}
