import { AsnParser, AsnSerializer } from "@peculiar/asn1-schema";
import { BasicConstraints, Certificate, KeyUsage, type Name } from "@peculiar/asn1-x509";
import { ecdsaDerSignatureToRaw } from "./ct";
import { sha256Hex } from "./fingerprint";

export interface CertificateInfo {
  sha256: string;
  // Versions before 0.1.5 retained only the fingerprint and display fields.
  derBase64?: string;
  subject: string;
  issuer: string;
  from: string;
  until: string;
  isCA: boolean;
}

export const MAX_INPUT = 256 * 1024;
const MAX_CHAIN = 16;

function decodeFile(bytes: Uint8Array): Uint8Array[] {
  if (bytes[0] === 0x30) return [bytes];
  const pem = new TextDecoder("utf-8", { fatal: true }).decode(bytes).trim();
  const result: Uint8Array[] = [];
  const block = /-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----\s*/y;
  while (block.lastIndex < pem.length) {
    const match = block.exec(pem);
    if (!match || result.length >= MAX_CHAIN) throw new Error();
    const base64 = match[1]!.replace(/\s/g, "");
    const binary = atob(base64);
    if (btoa(binary) !== base64) throw new Error();
    result.push(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
  }
  if (!result.length) throw new Error();
  return result;
}

function nameText(name: Name): string {
  const keys: Record<string, string> = { "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.6": "C", "2.5.4.11": "OU" };
  return Array.from(name).flatMap((set) => Array.from(set, ({ type, value }) =>
    (keys[type] ?? type) + "=" + value.toString())).join(", ")
    .replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 512) || "—";
}

function sameBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
  const other = new Uint8Array(b);
  return a.byteLength === b.byteLength && new Uint8Array(a).every((byte, i) => byte === other[i]);
}

async function parseDer(bytes: Uint8Array) {
  if (bytes.length > 65536) throw new Error();
  const der = Uint8Array.from(bytes).buffer;
  const cert = AsnParser.parse(der, Certificate);
  const tbs = cert.tbsCertificate;
  // Reject trailing data, non-canonical encodings and inconsistent signature identifiers.
  if (!sameBytes(AsnSerializer.serialize(cert), der) || !cert.signatureValue.byteLength ||
      !tbs.subjectPublicKeyInfo.subjectPublicKey.byteLength || !tbs.serialNumber.byteLength ||
      !sameBytes(AsnSerializer.serialize(tbs.signature), AsnSerializer.serialize(cert.signatureAlgorithm))) throw new Error();
  const extensions = tbs.extensions ?? [];
  if (new Set(extensions.map((e) => e.extnID)).size !== extensions.length) throw new Error();
  const constraints = extensions.find((e) => e.extnID === "2.5.29.19");
  const usage = extensions.find((e) => e.extnID === "2.5.29.15");
  const isCA = Boolean(constraints && AsnParser.parse(constraints.extnValue, BasicConstraints).cA);
  if (isCA && usage && !AsnParser.parse(usage.extnValue, KeyUsage).toJSON().includes("keyCertSign")) throw new Error();
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const info: CertificateInfo = {
    derBase64: btoa(binary),
    sha256: await sha256Hex(bytes), subject: nameText(tbs.subject), issuer: nameText(tbs.issuer), isCA,
    from: tbs.validity.notBefore.getTime().toISOString(), until: tbs.validity.notAfter.getTime().toISOString()
  };
  if (info.from > info.until) throw new Error();
  return { cert, info };
}

// Only a hint for explicit selection in the import dialog. Never build trust from a DN or AIA URL.
async function signedBy(leaf: Certificate, issuer: Certificate): Promise<boolean> {
  const keyInfo = issuer.tbsCertificate.subjectPublicKeyInfo;
  if (!leaf.tbsCertificateRaw || !sameBytes(AsnSerializer.serialize(leaf.tbsCertificate.issuer),
    AsnSerializer.serialize(issuer.tbsCertificate.subject))) return false;
  const oid = leaf.signatureAlgorithm.algorithm;
  const rsa = /^1\.2\.840\.113549\.1\.1\.(11|12|13)$/.exec(oid);
  const ec = /^1\.2\.840\.10045\.4\.3\.([234])$/.exec(oid);
  const spki = AsnSerializer.serialize(keyInfo);
  try {
    if (rsa) {
      const hash = { "11": "SHA-256", "12": "SHA-384", "13": "SHA-512" }[rsa[1]!]!;
      const name = "RSASSA-PKCS1-v1_5";
      const key = await crypto.subtle.importKey("spki", spki, { name, hash }, false, ["verify"]);
      return crypto.subtle.verify(name, key, leaf.signatureValue, leaf.tbsCertificateRaw);
    }
    if (ec) {
      const hash = { "2": "SHA-256", "3": "SHA-384", "4": "SHA-512" }[ec[1]!]!;
      const width = (keyInfo.subjectPublicKey.byteLength - 1) / 2;
      const namedCurve = new Map([[32, "P-256"], [48, "P-384"], [66, "P-521"]]).get(width);
      if (!namedCurve) return false;
      const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve }, false, ["verify"]);
      const signature = ecdsaDerSignatureToRaw(new Uint8Array(leaf.signatureValue), width);
      return await crypto.subtle.verify({ name: "ECDSA", hash }, key, Uint8Array.from(signature), leaf.tbsCertificateRaw);
    }
  } catch { /* No issuer suggestion for an unsupported key or malformed signature. */ }
  return false;
}

export async function inspectFiles(files: Uint8Array[]): Promise<{ certificates: CertificateInfo[]; issuerSha256?: string }> {
  try {
    if (!files.length || files.length > MAX_CHAIN || files.reduce((sum, f) => sum + f.length, 0) > MAX_INPUT) throw new Error();
    const blocks = files.flatMap(decodeFile);
    if (blocks.length > MAX_CHAIN) throw new Error();
    const parsed = await Promise.all(blocks.map(parseDer));
    const unique = [...new Map(parsed.map((item) => [item.info.sha256, item])).values()];
    const certificates = unique.map((item) => item.info);
    const leaves = unique.filter((item) => !item.info.isCA);
    if (leaves.length === 1) {
      const issuers = [];
      for (const candidate of unique) {
        if (candidate.info.isCA && await signedBy(leaves[0]!.cert, candidate.cert)) issuers.push(candidate.info.sha256);
      }
      if (issuers.length === 1) return { certificates, issuerSha256: issuers[0]! };
    }
    return { certificates };
  } catch {
    throw new Error("Нужны открытые сертификаты X.509 в PEM или DER, до 16 штук и 256 КиБ суммарно. Проверьте формат и отсутствие приватных ключей.");
  }
}

export async function certificateFromBackup(base64: string, sha256: string): Promise<CertificateInfo> {
  try {
    if (typeof base64 !== "string" || base64.length > 87384) throw new Error();
    const der = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
    const { info } = await parseDer(der);
    if (info.derBase64 !== base64 || info.sha256 !== sha256) throw new Error();
    return info;
  } catch {
    throw new Error("Повреждён сертификат или не совпадает его SHA-256.");
  }
}
