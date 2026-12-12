import QRCode from "qrcode";

/**
 * Generates an inline SVG string for a QR code strictly in-browser.
 * Zero external network calls, zero third-party QR APIs.
 */
export async function generateLocalQrSvg(text: string): Promise<string> {
  return QRCode.toString(text, {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 220,
    color: {
      dark: "#0f172a",
      light: "#ffffff",
    },
  });
}
