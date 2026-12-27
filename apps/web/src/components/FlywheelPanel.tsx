import { useCallback, useEffect, useState } from "react";
import { Download, Upload } from "lucide-react";
import { api } from "../lib/api";
import { SegmentedControl } from "./SegmentedControl";

const FORMAT_OPTIONS = [
  { id: "blueprint", label: "Summary" },
  { id: "dpo", label: "Fix pairs" },
  { id: "sft", label: "Examples" },
  { id: "hf", label: "Share file" },
] as const;

export function FlywheelPanel({
  adaptionConfigured,
  dpoCount,
}: {
  adaptionConfigured: boolean;
  dpoCount: number;
}) {
  const [fmt, setFmt] = useState<"dpo" | "sft" | "hf" | "blueprint">("blueprint");
  const [bundle, setBundle] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [pushing, setPushing] = useState(false);
  const [pushMsg, setPushMsg] = useState<string>("");

  const fetchPreview = useCallback(async (targetFmt: "dpo" | "sft" | "hf" | "blueprint") => {
    setLoading(true);
    setLoadError("");
    try {
      const res = await api.exportDataset(targetFmt);
      return res;
    } catch (err) {
      throw err instanceof Error ? err : new Error("Could not load dataset preview");
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void fetchPreview(fmt)
      .then((res) => {
        if (!cancelled) {
          setBundle(res);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setBundle(null);
          setLoadError(err instanceof Error ? err.message : "Could not load dataset preview");
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [fmt, dpoCount, fetchPreview]);

  const handleRetry = () => {
    void fetchPreview(fmt)
      .then((res) => {
        setBundle(res);
        setLoading(false);
      })
      .catch((err) => {
        setBundle(null);
        setLoadError(err instanceof Error ? err.message : "Could not load dataset preview");
        setLoading(false);
      });
  };

  const handlePush = async () => {
    setPushing(true);
    setPushMsg("Checking connection...");
    try {
      const res = await api.pushAdaption();
      setPushMsg(
        res.pushed
          ? `Sent to Adaption (status ${res.status_code ?? 200})`
          : res.reason || "No Adaption key connected yet. You can download the files below."
      );
    } catch (e) {
      setPushMsg(e instanceof Error ? e.message : "Could not send");
    } finally {
      setPushing(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="apple-card flex flex-wrap items-center justify-between gap-4 p-5">
        <div>
          <h3 className="font-display text-[17px] font-semibold" style={{ color: "var(--text)" }}>
            Training data for smarter AI
          </h3>
          <p className="mt-1 text-[13px]" style={{ color: "var(--text-secondary)" }}>
            Every stopped attack is saved as a clean example so your AI learns to stay safe.
          </p>
        </div>
        <SegmentedControl
          options={FORMAT_OPTIONS}
          value={fmt}
          onChange={setFmt}
          ariaLabel="Download format"
          idPrefix="fmt"
          showAccentUnderline={false}
        />
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {fmt !== "blueprint" && (
          <a
            href={api.exportDownloadUrl(fmt)}
            download={`faultline-${fmt}.jsonl`}
            rel="noopener"
            className="apple-btn-primary"
          >
            <Download className="h-3.5 w-3.5" strokeWidth={1.7} />
            Download {fmt.toUpperCase()} (.jsonl)
          </a>
        )}
        <button
          type="button"
          disabled={pushing}
          onClick={() => void handlePush()}
          className="apple-btn-secondary"
        >
          <Upload className="h-3.5 w-3.5" strokeWidth={1.6} />
          {pushing ? "Sending..." : "Send to Adaption"}
        </button>
        <span className="text-[12px]" style={{ color: "var(--text-muted)" }}>
          {adaptionConfigured ? "Connected" : "Saved locally"} · {dpoCount} examples
        </span>
      </div>

      {pushMsg && (
        <div role="status" className="apple-card-soft px-4 py-3 text-[13px]" style={{ color: "var(--text)" }}>
          {pushMsg}
        </div>
      )}

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-[6px] border px-4 py-3 text-[13px]"
          style={{
            background: "var(--danger-soft)",
            borderColor: "var(--danger-border)",
            color: "var(--danger)",
          }}
        >
          <span>Could not load export preview: {loadError}</span>
          <button
            type="button"
            onClick={handleRetry}
            className="apple-btn-secondary h-8 px-3 text-[12px]"
          >
            Retry
          </button>
        </div>
      ) : (
        <div className="apple-card p-5">
          <pre className="code-block max-h-[440px]">
            {loading ? "Loading..." : bundle ? JSON.stringify(bundle, null, 2) : "No export data available."}
          </pre>
        </div>
      )}
    </div>
  );
}
