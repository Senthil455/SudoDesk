import { useState } from "react";
import { toast } from "sonner";
import { Check, Copy, KeyRound, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/utils";

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      disabled={!value}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        } catch {
          toast.error("Clipboard access is unavailable");
        }
      }}
    >
      {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}

function OutputBox({ value, mono = true }: { value: string; mono?: boolean }) {
  return (
    <div className="relative">
      <pre className={cn("code-block max-h-64 whitespace-pre-wrap break-all", !mono && "font-sans")}>{value || "Output will appear here."}</pre>
      <div className="absolute right-2 top-2">
        <CopyButton value={value} />
      </div>
    </div>
  );
}

const OPERATIONS = [
  { value: "base64_encode", label: "Base64 encode" },
  { value: "base64_decode", label: "Base64 decode" },
  { value: "url_encode", label: "URL encode" },
  { value: "url_decode", label: "URL decode" },
  { value: "hex_encode", label: "Hex encode" },
  { value: "hex_decode", label: "Hex decode" },
  { value: "html_encode", label: "HTML entity encode" },
  { value: "html_decode", label: "HTML entity decode" },
];

export function EncodePanel() {
  const [operation, setOperation] = useState("base64_encode");
  const [input, setInput] = useState("");
  const [output, setOutput] = useState("");
  const [loading, setLoading] = useState(false);

  async function run() {
    if (!input) return;
    setLoading(true);
    try {
      const response = await api.post<{ output: string }>("/crypto/encode", { operation, input });
      setOutput(response.output);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "The operation failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3">
        <Field label="Operation" htmlFor="encoding-operation">
          <Select id="encoding-operation" value={operation} onChange={(event) => setOperation(event.target.value)}>
            {OPERATIONS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Input" htmlFor="encoding-input" hint="Processed in memory by the backend; nothing is stored.">
          <Textarea
            id="encoding-input"
            value={input}
            onChange={(event) => setInput(event.target.value)}
            className="min-h-[180px] font-mono text-[12px]"
            placeholder="Paste the value to transform…"
            maxLength={200000}
          />
        </Field>
        <Button onClick={() => void run()} loading={loading} disabled={!input}>
          Run operation
        </Button>
      </div>
      <div className="space-y-2">
        <p className="text-xs font-medium text-muted-foreground">Result</p>
        <OutputBox value={output} />
      </div>
    </div>
  );
}

export function HashPanel() {
  const [algorithm, setAlgorithm] = useState("sha256");
  const [input, setInput] = useState("");
  const [digest, setDigest] = useState("");
  const [loading, setLoading] = useState(false);

  async function run() {
    if (!input) return;
    setLoading(true);
    try {
      const response = await api.post<{ digest: string; algorithm: string }>("/crypto/hash", { algorithm, input });
      setDigest(response.digest);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Hashing failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3">
        <Field label="Algorithm" htmlFor="hash-algorithm">
          <Select id="hash-algorithm" value={algorithm} onChange={(event) => setAlgorithm(event.target.value)}>
            <option value="md5">MD5 (compatibility only)</option>
            <option value="sha1">SHA-1 (compatibility only)</option>
            <option value="sha256">SHA-256 (recommended)</option>
            <option value="sha512">SHA-512</option>
          </Select>
        </Field>
        <Field label="Input" htmlFor="hash-input">
          <Textarea id="hash-input" value={input} onChange={(event) => setInput(event.target.value)} className="min-h-[180px] font-mono text-[12px]" placeholder="Text to hash…" maxLength={1000000} />
        </Field>
        <Button onClick={() => void run()} loading={loading} disabled={!input}>
          Generate digest
        </Button>
      </div>
      <div className="space-y-2">
        <p className="text-xs font-medium text-muted-foreground">{algorithm.toUpperCase()} digest</p>
        <OutputBox value={digest} />
      </div>
    </div>
  );
}

interface Candidate {
  name: string;
  confidence: string;
  description: string;
}

export function IdentifyPanel() {
  const [value, setValue] = useState("");
  const [candidates, setCandidates] = useState<Candidate[] | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    if (value.trim().length < 8) {
      toast.error("Enter at least 8 characters of a hash value");
      return;
    }
    setLoading(true);
    try {
      const response = await api.post<{ candidates: Candidate[] }>("/crypto/identify-hash", { hash: value.trim() });
      setCandidates(response.candidates);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Identification failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
        <Field label="Hash value" htmlFor="hash-identify" className="flex-1" hint="Never paste an actual account password — only its hash.">
          <Input id="hash-identify" value={value} onChange={(event) => setValue(event.target.value)} className="font-mono text-[12px]" placeholder="5f4dcc3b5aa765d61d8327deb882cf99" maxLength={512} />
        </Field>
        <Button onClick={() => void run()} loading={loading} disabled={!value.trim()}>
          Identify
        </Button>
      </div>

      {candidates === null ? (
        <p className="rounded-lg border border-border/60 bg-surface/50 px-4 py-6 text-center text-xs text-muted-foreground">
          Heuristic identification based on length, alphabet and prefix. Results are probabilistic.
        </p>
      ) : candidates.length === 0 ? (
        <p className="rounded-lg border border-amber-500/25 bg-amber-500/[0.06] px-4 py-6 text-center text-xs text-amber-200/80">
          No common hash format matched. The value may be proprietary, truncated, salted or not a hash.
        </p>
      ) : (
        <ul className="space-y-1.5">
          {candidates.map((candidate) => (
            <li key={candidate.name} className="rounded-md border border-border/70 bg-surface/50 p-3">
              <div className="flex items-center gap-2">
                <KeyRound className="size-3.5 text-primary" />
                <span className="text-[12.5px] font-medium">{candidate.name}</span>
                <Badge variant={candidate.confidence === "high" ? "success" : candidate.confidence === "medium" ? "warning" : "secondary"}>
                  {candidate.confidence}
                </Badge>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{candidate.description}</p>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

interface StrengthResult {
  score: number;
  label: string;
  entropy_bits: number;
  length: number;
  checks: Record<string, boolean>;
  feedback: string[];
  crack_time_estimate: string;
}

const CHECK_LABELS: Record<string, string> = {
  length_12: "At least 12 characters",
  lowercase: "Lowercase letter",
  uppercase: "Uppercase letter",
  number: "Number",
  symbol: "Symbol",
  no_repeats: "No repeated runs",
  no_sequences: "No keyboard sequences",
  not_common: "Not in common lists",
  unique_chars: "Enough unique characters",
};

export function PasswordStrengthPanel() {
  const [value, setValue] = useState("");
  const [result, setResult] = useState<StrengthResult | null>(null);
  const [loading, setLoading] = useState(false);

  async function analyze() {
    if (!value) return;
    setLoading(true);
    try {
      const response = await api.post<StrengthResult>("/crypto/password-strength", { password: value });
      setResult(response);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  const color = result
    ? result.score >= 3
      ? "bg-emerald-400"
      : result.score === 2
        ? "bg-amber-400"
        : "bg-red-400"
    : "bg-muted";

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
        <Field label="Value to assess" htmlFor="strength-input" className="flex-1" hint="Evaluated in memory server-side. Never stored, logged or audited.">
          <Input id="strength-input" type="password" value={value} onChange={(event) => setValue(event.target.value)} placeholder="Enter a passphrase to evaluate" maxLength={1024} />
        </Field>
        <Button onClick={() => void analyze()} loading={loading} disabled={!value}>
          Analyze
        </Button>
      </div>

      {result ? (
        <div className="space-y-4">
          <div className="rounded-lg border border-border/70 bg-surface/50 p-4">
            <div className="flex items-center justify-between">
              <p className="text-sm font-medium">
                {result.label} <span className="text-muted-foreground">({result.score}/4)</span>
              </p>
              <span className="font-mono text-[11px] text-muted-foreground">{result.entropy_bits} bits</span>
            </div>
            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
              <div className={cn("h-full rounded-full transition-all", color)} style={{ width: `${((result.score + 1) / 5) * 100}%` }} />
            </div>
            <p className="mt-2 text-[11px] text-muted-foreground">
              Estimated offline crack time: <span className="text-foreground">{result.crack_time_estimate}</span>
            </p>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            {Object.entries(result.checks).map(([key, passed]) => (
              <div key={key} className="flex items-center gap-2 rounded-md border border-border/60 bg-surface/40 px-2.5 py-1.5 text-[11px]">
                <span className={cn("grid size-3.5 place-items-center rounded-full", passed ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/15 text-red-300")}>
                  {passed ? <Check className="size-2.5" /> : <ShieldAlert className="size-2.5" />}
                </span>
                <span className={passed ? "text-foreground/85" : "text-muted-foreground"}>{CHECK_LABELS[key] ?? key}</span>
              </div>
            ))}
          </div>

          {result.feedback.length ? (
            <ul className="space-y-1 rounded-lg border border-border/60 bg-surface/40 p-3 text-[11.5px] leading-relaxed text-muted-foreground">
              {result.feedback.map((item) => (
                <li key={item}>• {item}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

interface CertificateResult {
  subject: Record<string, string>;
  issuer: Record<string, string>;
  serial_number: string;
  not_before: string;
  not_after: string;
  days_remaining: number;
  is_expired: boolean;
  signature_algorithm: string;
  public_key_algorithm: string;
  public_key_size: number | null;
  san: string[];
  fingerprint_sha256: string;
  is_ca: boolean;
  version: number;
}

export function CertificatePanel() {
  const [pem, setPem] = useState("");
  const [result, setResult] = useState<CertificateResult | null>(null);
  const [loading, setLoading] = useState(false);

  async function inspect() {
    setLoading(true);
    try {
      const response = await api.post<CertificateResult>("/crypto/certificate", { pem });
      setResult(response);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Certificate inspection failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3">
        <Field label="PEM certificate" htmlFor="certificate-pem" hint="Provide the full -----BEGIN CERTIFICATE----- block. Parsed locally by the backend.">
          <Textarea id="certificate-pem" value={pem} onChange={(event) => setPem(event.target.value)} className="min-h-[240px] font-mono text-[10.5px]" placeholder={"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"} maxLength={50000} />
        </Field>
        <Button onClick={() => void inspect()} loading={loading} disabled={pem.length < 50}>
          Inspect certificate
        </Button>
      </div>

      <div>
        {!result ? (
          <p className="rounded-lg border border-border/60 bg-surface/50 px-4 py-8 text-center text-xs text-muted-foreground">
            Subject, issuer, validity, key algorithm, SANs and SHA-256 fingerprint will be shown here.
          </p>
        ) : (
          <div className="space-y-3">
            <div className={cn("rounded-lg border p-3 text-xs", result.is_expired ? "border-red-500/30 bg-red-500/10 text-red-200" : "border-emerald-500/25 bg-emerald-500/[0.06] text-emerald-200")}>
              {result.is_expired ? "Certificate is expired" : `Valid · expires in ${result.days_remaining} days`}
            </div>
            <dl className="space-y-2 text-[11.5px]">
              {[
                { label: "Subject CN", value: result.subject.commonName ?? Object.values(result.subject)[0] ?? "—" },
                { label: "Issuer", value: result.issuer.organizationName ?? result.issuer.commonName ?? "—" },
                { label: "Serial", value: result.serial_number },
                { label: "Not before", value: result.not_before },
                { label: "Not after", value: result.not_after },
                { label: "Signature", value: result.signature_algorithm },
                { label: "Public key", value: `${result.public_key_algorithm}${result.public_key_size ? ` ${result.public_key_size} bit` : ""}` },
                { label: "CA", value: result.is_ca ? "Yes" : "No" },
                { label: "SHA-256", value: result.fingerprint_sha256 },
              ].map((item) => (
                <div key={item.label} className="flex items-start justify-between gap-3 rounded border border-border/60 bg-surface/40 px-2.5 py-1.5">
                  <dt className="shrink-0 text-muted-foreground">{item.label}</dt>
                  <dd className="break-all text-right font-mono text-[10.5px] text-foreground">{item.value}</dd>
                </div>
              ))}
            </dl>
            {result.san.length ? (
              <div className="rounded border border-border/60 bg-surface/40 p-2.5">
                <p className="text-[10px] uppercase tracking-wide text-muted-foreground">Subject alternative names</p>
                <p className="mt-1 break-all font-mono text-[10.5px] text-foreground">{result.san.join(", ")}</p>
              </div>
            ) : null}
          </div>
        )}
      </div>
    </div>
  );
}
