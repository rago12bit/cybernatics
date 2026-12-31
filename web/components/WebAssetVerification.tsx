"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ApiError,
  getAssetVerification,
  listAssets,
  registerWebAsset,
  setWebAssetSource,
  verifyAsset,
} from "@/lib/api";
import type { AssetSummary, AssetVerification } from "@/lib/types";
import { Button } from "@/design-system/primitives/Button";
import "./web-asset-verify.css";

/** Registering and verifying ownership of a web/DAST target (plan §22.4) -- the gate every DAST
 * campaign (Week 49 task 3) sits behind. `assetId` present: load and show an existing
 * registration's current state (used by `/app/projects/[id]/verify`). Absent: shows the
 * registration form first, then the same instructions/check-now view once submitted (used by
 * `/app/projects/new-web`) -- no navigation needed, the component just swaps its own view. */
export function WebAssetVerification({ assetId }: { assetId?: string }) {
  const [verification, setVerification] = useState<AssetVerification | null>(null);
  const [domain, setDomain] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "well_known">("dns_txt");
  const [sources, setSources] = useState<AssetSummary[]>([]);
  const [sourceId, setSourceId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [linkTo, setLinkTo] = useState("");
  const [linkNote, setLinkNote] = useState<string | null>(null);

  // The projects this site's code could come from, for the optional link. If they don't load, the
  // form still works: the link is optional.
  useEffect(() => {
    listAssets()
      .then((all) => setSources(all.filter((a) => a.source_type === "git" || a.source_type === "archive")))
      .catch(() => setSources([]));
  }, []);

  useEffect(() => {
    if (!assetId) return;
    getAssetVerification(assetId).then(setVerification, (e) =>
      setError(e instanceof ApiError ? e.message : "Failed to load"),
    );
  }, [assetId]);

  // The picker on a registered site starts at its current link.
  useEffect(() => {
    setLinkTo(verification?.source_asset_id ?? "");
  }, [verification?.source_asset_id]);

  async function saveLink() {
    if (!verification) return;
    setBusy(true);
    setError(null);
    setLinkNote(null);
    try {
      const next = await setWebAssetSource(verification.asset_id, linkTo || null);
      setVerification(next);
      setLinkNote(next.source_label ? `Linked to ${next.source_label}.` : "No longer linked.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not change the link");
    } finally {
      setBusy(false);
    }
  }

  async function register() {
    if (!domain.trim()) {
      setError("Enter a domain, e.g. example.com.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setVerification(await registerWebAsset(domain.trim(), method, sourceId || undefined));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not register this target");
    } finally {
      setBusy(false);
    }
  }

  async function checkNow() {
    if (!verification) return;
    setBusy(true);
    setError(null);
    try {
      setVerification(await verifyAsset(verification.asset_id));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not run the check");
    } finally {
      setBusy(false);
    }
  }

  if (!verification) {
    return (
      <div>
        <p className="small muted ds-wav-intro">
          Prove you control a domain before Sekurova will run any DAST scan against it:
          scanning a site without permission isn&apos;t a feature, it&apos;s an attack.
          Choose a domain and a verification method below.
        </p>
        {error && <p className="ds-wav-error" role="alert">{error}</p>}
        <div className="ds-wav-row">
          <label className="ds-wav-label" htmlFor="wav-domain" style={{ marginBottom: 0 }}>
            Domain
          </label>
          <input
            id="wav-domain"
            type="text"
            placeholder="example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
        </div>
        <fieldset className="ds-wav-methods">
          <legend className="ds-wav-label">Verification method</legend>
          <label>
            <input
              type="radio"
              name="wav-method"
              checked={method === "dns_txt"}
              onChange={() => setMethod("dns_txt")}
            />
            DNS TXT record
          </label>
          <label>
            <input
              type="radio"
              name="wav-method"
              checked={method === "well_known"}
              onChange={() => setMethod("well_known")}
            />
            .well-known file
          </label>
        </fieldset>
        {sources.length > 0 && (
          <div className="ds-wav-source">
            <label className="ds-wav-label" htmlFor="wav-source">
              Source code (optional)
            </label>
            <select id="wav-source" value={sourceId} onChange={(e) => setSourceId(e.target.value)}>
              <option value="">Not linked</option>
              {sources.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.label}
                </option>
              ))}
            </select>
            <p className="small muted">
              The project this site runs. When a scan of the running site finds a problem on a route,
              Sekurova looks for the same weakness in that route&apos;s code and marks the Issue
              confirmed at runtime.
            </p>
          </div>
        )}
        <Button variant="primary" onClick={register} disabled={busy}>
          {busy ? "Registering…" : "Register target"}
        </Button>
      </div>
    );
  }

  return (
    <div>
      {error && <p className="ds-wav-error" role="alert">{error}</p>}
      <p>
        Target: <strong>{verification.domain}</strong>
      </p>
      <dl className="ds-wav-instructions">
        {verification.method === "dns_txt" ? (
          <>
            <dt>Create a DNS TXT record</dt>
            <dd>
              Name: <code className="ds-wav-code">{verification.record_name}</code>
            </dd>
            <dd>
              Value: <code className="ds-wav-code">{verification.record_value}</code>
            </dd>
          </>
        ) : (
          <>
            <dt>Serve a file at this exact URL</dt>
            <dd>
              <code className="ds-wav-code">{verification.well_known_url}</code>
            </dd>
            <dt>Containing exactly this content</dt>
            <dd>
              <code className="ds-wav-code">{verification.file_content}</code>
            </dd>
          </>
        )}
      </dl>

      <span className={`ds-wav-status ds-wav-status-${verification.status}`}>
        {verification.status === "pending" && "Not yet verified"}
        {verification.status === "verified" && "✓ Verified"}
        {verification.status === "failed" && "✗ Verification failed"}
      </span>
      <Button onClick={checkNow} disabled={busy}>
        {busy ? "Checking…" : "Check now"}
      </Button>
      {verification.last_error && verification.status !== "verified" && (
        <p className="ds-wav-last-error">{verification.last_error}</p>
      )}
      <SourceLink
        verification={verification}
        sources={sources}
        value={linkTo}
        onChange={(v) => {
          setLinkTo(v);
          setLinkNote(null);
        }}
        onSave={saveLink}
        busy={busy}
        note={linkNote}
      />
      {verification.status === "verified" && (
        <p className="small muted" style={{ marginTop: "0.75rem" }}>
          This re-checks the moment any DAST campaign starts, so a passing check here
          isn&apos;t trusted forever.{" "}
          <Link href={`/app/projects/${verification.asset_id}/campaigns`}>
            Start a DAST campaign →
          </Link>
        </p>
      )}
    </div>
  );
}

/** A registered site's link to its code project: shown, changed or removed in place. Changing it
 * keeps the site's verification (registering again would reset it). */
function SourceLink({
  verification,
  sources,
  value,
  onChange,
  onSave,
  busy,
  note,
}: {
  verification: AssetVerification;
  sources: AssetSummary[];
  value: string;
  onChange: (v: string) => void;
  onSave: () => void;
  busy: boolean;
  note: string | null;
}) {
  const current = verification.source_asset_id ?? "";
  // The linked project stays choosable even if the list did not load or no longer includes it.
  const options =
    current && !sources.some((a) => a.id === current)
      ? [{ id: current, label: verification.source_label ?? current }, ...sources]
      : sources;
  if (options.length === 0) return null;
  return (
    <div className="ds-wav-source ds-wav-source-linked">
      <label className="ds-wav-label" htmlFor="wav-linked-source">
        Source code
      </label>
      <div className="ds-wav-row">
        <select id="wav-linked-source" value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">Not linked</option>
          {options.map((a) => (
            <option key={a.id} value={a.id}>
              {a.label}
            </option>
          ))}
        </select>
        <Button onClick={onSave} disabled={busy || value === current}>
          Save link
        </Button>
      </div>
      {note ? (
        <p className="small muted" role="status">{note}</p>
      ) : (
        <p className="small muted">
          A finding on a route of this site is checked against that route&apos;s code in this project.
        </p>
      )}
    </div>
  );
}
