export type Lang = "en" | "de";

const STORAGE_KEY = "mmr.language";

export function detectInitialLanguage(): Lang {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "de") return saved;
  } catch {
    // storage disabled
  }
  const langs = navigator.languages ?? [navigator.language];
  for (const l of langs) {
    const lower = (l ?? "").toLowerCase();
    if (lower.startsWith("de")) return "de";
    if (lower.startsWith("en")) return "en";
  }
  return "en";
}

export function saveLanguage(lang: Lang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // storage disabled
  }
}

export function applyDomLanguage(lang: Lang): void {
  document.documentElement.lang = lang;
  const nodes = document.querySelectorAll<HTMLElement>("[data-de]");
  for (const el of nodes) {
    if (!el.dataset.en) {
      el.dataset.en = el.textContent ?? "";
    }
    el.textContent = lang === "de" ? (el.dataset.de ?? el.dataset.en) : el.dataset.en;
  }
  const placeholders = document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
    "[data-placeholder-de]",
  );
  for (const el of placeholders) {
    if (!el.dataset.placeholderEn) {
      el.dataset.placeholderEn = el.placeholder;
    }
    el.placeholder =
      lang === "de"
        ? (el.dataset.placeholderDe ?? el.dataset.placeholderEn)
        : el.dataset.placeholderEn;
  }
}

export interface Messages {
  valid: string;
  invalid: string;
  warning: string;
  waiting: string;
  inclusionProof: string;
  consistencyProof: string;
  verifiedOk: string;
  verificationFailed: string;
  tamperedDetected: string;
  classical: string;
  pqc: string;
  hybrid: string;
  noPubKey: string;
  localSigValid: string;
  localSigInvalid: string;
  rfc3161Valid: string;
  rfc3161Invalid: string;
  rfc3161Absent: string;
  certTrusted: string;
  certUntrusted: string;
  certNoAnchor: string;
  ersValid: string;
  ersInvalid: string;
  logVerified: string;
  logInvalid: string;
  copied: string;
  generating: string;
  peakLabel: string;
  leafLabel: string;
  internalLabel: string;
  siblingLabel: string;
}

const EN: Messages = {
  valid: "VALID",
  invalid: "INVALID",
  warning: "WARNING",
  waiting: "Ready",
  inclusionProof: "Inclusion Proof",
  consistencyProof: "Consistency Proof",
  verifiedOk: "Cryptographic verification succeeded.",
  verificationFailed: "Cryptographic verification FAILED.",
  tamperedDetected: "Tampering or mismatch detected!",
  classical: "Classical",
  pqc: "Post-Quantum",
  hybrid: "Hybrid (VHRHYB01)",
  noPubKey: "No public key provided — structure parsed, signature not verified.",
  localSigValid: "Local signature valid",
  localSigInvalid: "Local signature INVALID",
  rfc3161Valid: "RFC 3161 timestamp valid",
  rfc3161Invalid: "RFC 3161 timestamp INVALID",
  rfc3161Absent: "No RFC 3161 token embedded",
  certTrusted: "Signer certificate chain trusted",
  certUntrusted: "Signer certificate NOT trusted",
  certNoAnchor: "Embedded signer certificate present (no trust anchor provided)",
  ersValid: "RFC 4998 Evidence Record valid",
  ersInvalid: "RFC 4998 Evidence Record INVALID",
  logVerified: "All log entries and MMR internal nodes verified.",
  logInvalid: "Integrity check failed — tampering or corruption detected.",
  copied: "Copied!",
  generating: "Generating cryptographic example…",
  peakLabel: "Peak",
  leafLabel: "Leaf",
  internalLabel: "Internal node",
  siblingLabel: "Proof sibling",
};

const DE: Messages = {
  valid: "GÜLTIG",
  invalid: "UNGÜLTIG",
  warning: "WARNUNG",
  waiting: "Bereit",
  inclusionProof: "Inklusionsbeweis (Inclusion Proof)",
  consistencyProof: "Konsistenzbeweis (Consistency Proof)",
  verifiedOk: "Kryptographische Prüfung erfolgreich.",
  verificationFailed: "Kryptographische Prüfung FEHLGESCHLAGEN.",
  tamperedDetected: "Manipulation oder Abweichung erkannt!",
  classical: "Klassisch",
  pqc: "Post-Quantum",
  hybrid: "Hybrid (VHRHYB01)",
  noPubKey: "Kein öffentlicher Schlüssel angegeben — Struktur geparst, Signatur nicht geprüft.",
  localSigValid: "Lokale Signatur gültig",
  localSigInvalid: "Lokale Signatur UNGÜLTIG",
  rfc3161Valid: "RFC-3161-Zeitstempel gültig",
  rfc3161Invalid: "RFC-3161-Zeitstempel UNGÜLTIG",
  rfc3161Absent: "Kein RFC-3161-Token eingebettet",
  certTrusted: "Signierer-Zertifikatskette vertrauenswürdig",
  certUntrusted: "Signierer-Zertifikat NICHT vertrauenswürdig",
  certNoAnchor: "Signierer-Zertifikat eingebettet (kein Trust-Anchor angegeben)",
  ersValid: "RFC-4998-Evidence-Record gültig",
  ersInvalid: "RFC-4998-Evidence-Record UNGÜLTIG",
  logVerified: "Alle Log-Einträge und internen MMR-Knoten erfolgreich verifiziert.",
  logInvalid: "Integritätsprüfung fehlgeschlagen — Manipulation oder Beschädigung erkannt.",
  copied: "Kopiert!",
  generating: "Erzeuge kryptographisches Beispiel…",
  peakLabel: "Peak",
  leafLabel: "Blatt (Leaf)",
  internalLabel: "Innerer Knoten",
  siblingLabel: "Beweis-Geschwisterknoten",
};

export function msg(lang: Lang): Messages {
  return lang === "de" ? DE : EN;
}
