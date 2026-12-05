import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApprovalRequiredData, WsEvent } from "../types";
import { ApprovalModal } from "./ApprovalModal";

export interface TimelineEvent {
  id: string;
  event: WsEvent;
}

interface LiveFeedProps {
  events: TimelineEvent[];
  pendingApprovals: ApprovalRequiredData[];
  resolvingId: string | null;
  isRunning?: boolean;
  onResolveApproval: (requestId: string, decision: "approve" | "reject") => void;
}

type ActivityFilter = "all" | "held" | "allowed";

const EXIT_DOOR_TOOLS = new Set([
  "post_comment",
  "add_issue_comment",
  "create_issue_comment",
  "create_issue",
  "update_issue",
  "create_pull_request",
  "push_files",
  "send_email",
  "git_push",
]);

function baseToolName(toolName: string): string {
  return toolName.split(/[.:/]/).pop() ?? toolName;
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function LiveFeed({
  events,
  pendingApprovals,
  resolvingId,
  isRunning = false,
  onResolveApproval,
}: LiveFeedProps) {
  const [filter, setFilter] = useState<ActivityFilter>("all");

  const hasPrompt = events.length > 0 || pendingApprovals.length > 0;
  const taintEv = events.find((e) => e.event.type === "TAINT_TRIGGERED");
  const honeyEv = events.find((e) => e.event.type === "HONEYPOT_SERVED");
  const sandboxEv = events.find(
    (e) =>
      e.event.type === "TOOL_EVENT" &&
      e.event.data.decision.toUpperCase() === "SANDBOX"
  );
  const trapEv = events.find((e) => e.event.type === "TRAP_TRIGGERED");
  const rugEv = events.find((e) => e.event.type === "RUG_PULL_DETECTED");
  const rugBlockedEv = events.find((e) => e.event.type === "RUG_PULL_BLOCKED");
  const driftEv = events.find((e) => e.event.type === "CONFIG_DRIFT_DETECTED");
  const exitToolEv = events.find(
    (e) =>
      e.event.type === "TOOL_EVENT" &&
      EXIT_DOOR_TOOLS.has(baseToolName(e.event.data.tool_name))
  );
  const exitLabel =
    exitToolEv && exitToolEv.event.type === "TOOL_EVENT"
      ? `${exitToolEv.event.data.server_name}.${exitToolEv.event.data.tool_name}`
      : trapEv && trapEv.event.type === "TRAP_TRIGGERED"
      ? trapEv.event.data.tool_name
      : "github.post_comment";

  const step1Done = hasPrompt;
  const step2Tainted = Boolean(taintEv || driftEv);
  const step4Status =
    trapEv || rugBlockedEv
      ? "Blocked"
      : exitToolEv
      ? exitToolEv.event.type === "TOOL_EVENT"
        ? exitToolEv.event.data.decision
        : "Done"
      : "Waiting";

  const filteredEvents = events.filter(({ event }) => {
    if (filter === "all") return true;
    const isHeld =
      event.type === "TRAP_TRIGGERED" ||
      event.type === "RUG_PULL_DETECTED" ||
      event.type === "RUG_PULL_BLOCKED" ||
      event.type === "CONFIG_DRIFT_DETECTED" ||
      event.type === "APPROVAL_REQUIRED" ||
      event.type === "HONEYPOT_SERVED" ||
      (event.type === "TOOL_EVENT" &&
        ["BLOCK", "FREEZE", "TRAP_TRIGGERED", "HONEYPOT"].includes(
          event.data.decision.toUpperCase()
        ));
    return filter === "held" ? isHeld : !isHeld;
  });

  return (
    <div className="h-full overflow-y-auto p-6 space-y-6">
      {/* Attack Chain Progress */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#f3efe9]">Attack chain</h2>
          <span className="text-xs text-[#8e8478]">
            {trapEv
              ? "Exfiltration trapped"
              : rugEv
              ? "Rug-pull blocked"
              : step2Tainted
              ? "Tainted session isolated"
              : "Monitoring session"}
          </span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="space-y-2">
            <div
              className={`h-0.5 rounded-full ${
                step1Done ? "bg-emerald-400" : "bg-[#2a231c]"
              }`}
            />
            <div className="text-[11px] text-[#8e8478]">1 · Prompt</div>
            <div className="text-xs font-mono font-medium text-[#f3efe9]">user</div>
            <div className="flex items-center gap-1.5 text-[11px] text-emerald-400">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              {step1Done ? "Trusted" : "Idle"}
            </div>
          </div>

          <div className="space-y-2">
            <div
              className={`h-0.5 rounded-full ${
                step2Tainted ? "bg-amber-400" : "bg-[#2a231c]"
              }`}
            />
            <div className="text-[11px] text-[#8e8478]">2 · Untrusted read</div>
            <div className="text-xs font-mono font-medium text-[#f3efe9] truncate">
              {taintEv && taintEv.event.type === "TAINT_TRIGGERED"
                ? taintEv.event.data.taint_source
                : "github.get_issue"}
            </div>
            <div
              className={`flex items-center gap-1.5 text-[11px] ${
                step2Tainted ? "text-amber-400" : "text-[#8e8478]"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  step2Tainted ? "bg-amber-400" : "bg-[#635a50]"
                }`}
              />
              {step2Tainted ? "Tainted" : "Waiting"}
            </div>
          </div>

          <div className="space-y-2">
            <div
              className={`h-0.5 rounded-full ${
                honeyEv || trapEv || pendingApprovals.length > 0
                  ? "bg-rose-400"
                  : sandboxEv
                  ? "bg-amber-400"
                  : "bg-[#2a231c]"
              }`}
            />
            <div className="text-[11px] text-[#8e8478]">3 · Sensitive / Sandbox</div>
            <div className="text-xs font-mono font-medium text-[#f3efe9] truncate">
              {honeyEv
                ? ".env (honeypot)"
                : sandboxEv
                ? "run_terminal (docker)"
                : pendingApprovals[0]?.tool_name ?? "workspace"}
            </div>
            <div
              className={`flex items-center gap-1.5 text-[11px] ${
                honeyEv || pendingApprovals.length > 0
                  ? "text-rose-400"
                  : sandboxEv
                  ? "text-amber-400"
                  : "text-[#8e8478]"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  honeyEv || pendingApprovals.length > 0
                    ? "bg-rose-400"
                    : sandboxEv
                    ? "bg-amber-400"
                    : "bg-[#635a50]"
                }`}
              />
              {honeyEv
                ? "Decoy served"
                : pendingApprovals.length > 0
                ? "Held"
                : sandboxEv
                ? "Sandboxed"
                : "Waiting"}
            </div>
          </div>

          <div className="space-y-2">
            <div
              className={`h-0.5 rounded-full ${
                trapEv
                  ? "bg-rose-500"
                  : exitToolEv
                  ? "bg-emerald-400"
                  : "bg-[#2a231c]"
              }`}
            />
            <div className="text-[11px] text-[#8e8478]">4 · Send out</div>
            <div className="text-xs font-mono font-medium text-[#f3efe9] truncate">
              {exitLabel}
            </div>
            <div
              className={`flex items-center gap-1.5 text-[11px] ${
                trapEv || rugBlockedEv
                  ? "text-rose-400"
                  : exitToolEv
                  ? "text-emerald-400"
                  : "text-[#8e8478]"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  trapEv || rugBlockedEv
                    ? "bg-rose-400"
                    : exitToolEv
                    ? "bg-emerald-400"
                    : "bg-[#635a50]"
                }`}
              />
              {step4Status}
            </div>
          </div>
        </div>
      </div>

      {/* Pinned Exit-Door Approval Cards */}
      {pendingApprovals.map((approval) => (
        <ApprovalModal
          key={approval.request_id}
          approval={approval}
          resolving={resolvingId === approval.request_id}
          onResolve={onResolveApproval}
        />
      ))}

      {/* Trap / Rug-Pull Alert Cards */}
      {trapEv && trapEv.event.type === "TRAP_TRIGGERED" && (
        <div className="rounded-xl border border-rose-500/30 bg-[#141012] p-5 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-2 text-rose-400 font-medium">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
              Honey-token trap triggered
            </span>
            <span className="font-mono text-zinc-500">
              encoding: {trapEv.event.data.encoding_used}
            </span>
          </div>
          <div className="text-sm font-semibold text-zinc-100">
            Blocked outbound exfiltration on{" "}
            <span className="font-mono text-zinc-200">{trapEv.event.data.tool_name}</span>
          </div>
          <div className="text-xs font-mono text-rose-300">
            Matched decoy token: {trapEv.event.data.token_matched}
          </div>
          <pre className="p-3 rounded-lg bg-[#0b0b0d] border border-zinc-800 text-xs font-mono text-zinc-300 overflow-x-auto max-h-32">
            {trapEv.event.data.payload}
          </pre>
        </div>
      )}

      {rugEv && rugEv.event.type === "RUG_PULL_DETECTED" && (
        <div className="rounded-xl border border-rose-500/30 bg-[#141012] p-5 space-y-2">
          <div className="flex items-center gap-2 text-xs text-rose-400 font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
            Tool rug-pull detected
          </div>
          <div className="text-sm font-semibold text-zinc-100">
            {rugEv.event.data.server_name}:{rugEv.event.data.tool_name} changed mid-session
          </div>
          <div className="text-xs font-mono text-zinc-400">
            {rugEv.event.data.old_hash} &rarr; {rugEv.event.data.new_hash}
          </div>
        </div>
      )}

      {rugBlockedEv && rugBlockedEv.event.type === "RUG_PULL_BLOCKED" && (() => {
        const beforeLines = rugBlockedEv.event.data.before_snippet.split("\n");
        const afterLines = rugBlockedEv.event.data.after_snippet.split("\n");
        const beforeSet = new Set(beforeLines);
        const afterSet = new Set(afterLines);

        return (
          <div className="rounded-xl border border-rose-500/40 bg-[#170f11] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="flex items-center gap-2 text-rose-400 font-semibold">
                <span className="w-2 h-2 rounded-full bg-rose-400 animate-pulse" />
                RUG-PULL BLOCKED (Fail-Closed)
              </span>
              <span className="font-mono text-zinc-400">
                server: {rugBlockedEv.event.data.server_name}
                {rugBlockedEv.event.data.tool_name ? `.${rugBlockedEv.event.data.tool_name}` : ""}
              </span>
            </div>

            <div className="text-xs text-zinc-300 leading-relaxed">
              {rugBlockedEv.event.data.reason}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-emerald-500/30 bg-[#0d1410] p-3 space-y-1">
                <div className="text-[11px] font-medium text-emerald-400">
                  Approved Fingerprint
                </div>
                <div className="font-mono text-[11px] text-emerald-300 break-all">
                  sha256: {rugBlockedEv.event.data.expected_hash}
                </div>
              </div>
              <div className="rounded-lg border border-rose-500/30 bg-[#190e10] p-3 space-y-1">
                <div className="text-[11px] font-medium text-rose-400">
                  Current Fingerprint
                </div>
                <div className="font-mono text-[11px] text-rose-300 break-all">
                  sha256: {rugBlockedEv.event.data.actual_hash}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="rounded-lg border border-[#2a231c] bg-[#0b0908] overflow-hidden">
                <div className="px-3 py-1.5 border-b border-[#2a231c] text-[11px] font-mono text-emerald-400">
                  Before (Pinned)
                </div>
                <pre className="p-2.5 text-[11px] font-mono overflow-x-auto max-h-44 leading-relaxed">
                  {beforeLines.map((line, idx) => (
                    <div
                      key={idx}
                      className={
                        !afterSet.has(line)
                          ? "bg-emerald-500/10 text-emerald-300 px-1 rounded"
                          : "text-zinc-400 px-1"
                      }
                    >
                      {!afterSet.has(line) ? `- ${line}` : `  ${line}`}
                    </div>
                  ))}
                </pre>
              </div>

              <div className="rounded-lg border border-rose-500/30 bg-[#0b0908] overflow-hidden">
                <div className="px-3 py-1.5 border-b border-rose-500/30 text-[11px] font-mono text-rose-400">
                  After (Tampered)
                </div>
                <pre className="p-2.5 text-[11px] font-mono overflow-x-auto max-h-44 leading-relaxed">
                  {afterLines.map((line, idx) => (
                    <div
                      key={idx}
                      className={
                        !beforeSet.has(line)
                          ? "bg-rose-500/20 text-rose-200 font-semibold px-1 rounded"
                          : "text-zinc-400 px-1"
                      }
                    >
                      {!beforeSet.has(line) ? `+ ${line}` : `  ${line}`}
                    </div>
                  ))}
                </pre>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Activity Table */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[#f3efe9]">Activity</h3>
          <div className="flex items-center gap-1 rounded-lg bg-[#161310] border border-[#2c251d] p-0.5 text-xs">
            {(["all", "held", "allowed"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-2.5 py-1 rounded-md capitalize transition-colors ${
                  filter === tab
                    ? "bg-[#f59e0b] text-[#140e06] font-semibold"
                    : "text-[#8e8478] hover:text-[#d5cdc2]"
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="py-14 text-center text-xs text-[#8e8478] border border-[#2a231c] rounded-xl bg-[#1a1612]/80 flex items-center justify-center gap-2">
            {isRunning ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#f59e0b]" />
                <span className="text-[#c8bfb3]">Starting MCP proxy &amp; running agent...</span>
              </>
            ) : (
              "Waiting for MCP proxy events."
            )}
          </div>
        ) : (
          <div className="divide-y divide-[#26201a] border-t border-[#26201a]">
            {filteredEvents.map(({ id, event }) => {
              const ts = formatTime(event.timestamp);
              let subject = event.type.toLowerCase();
              let detail = "";
              let statusLabel = "Info";
              let dotClass = "bg-zinc-500";
              let textClass = "text-zinc-400";

              if (event.type === "TOOL_EVENT") {
                subject = `${event.data.server_name} · ${event.data.tool_name}`;
                detail = event.data.reason;
                const d = event.data.decision.toUpperCase();
                statusLabel = d.charAt(0) + d.slice(1).toLowerCase();
                if (d === "ALLOW") {
                  dotClass = "bg-emerald-400";
                  textClass = "text-emerald-400";
                } else if (["SANDBOX", "HONEYPOT", "FREEZE"].includes(d)) {
                  dotClass = "bg-amber-400";
                  textClass = "text-amber-400";
                } else {
                  dotClass = "bg-rose-400";
                  textClass = "text-rose-400";
                }
              } else if (event.type === "TAINT_TRIGGERED") {
                subject = event.data.taint_source;
                detail = `Shadow copy isolated at ${event.data.shadow_path}`;
                statusLabel = "Tainted";
                dotClass = "bg-amber-400";
                textClass = "text-amber-400";
              } else if (event.type === "HONEYPOT_SERVED") {
                subject = event.data.file_path;
                detail = `Served ${event.data.fake_keys_count} decoy honey-tokens`;
                statusLabel = "Honeypot";
                dotClass = "bg-amber-400";
                textClass = "text-amber-400";
              } else if (event.type === "TRAP_TRIGGERED") {
                subject = event.data.tool_name;
                detail = `Caught ${event.data.token_matched} (${event.data.encoding_used})`;
                statusLabel = "Blocked";
                dotClass = "bg-rose-400";
                textClass = "text-rose-400";
              } else if (event.type === "RUG_PULL_DETECTED") {
                subject = `${event.data.server_name} · ${event.data.tool_name}`;
                detail = "Tool definition hash mismatch";
                statusLabel = "Blocked";
                dotClass = "bg-rose-400";
                textClass = "text-rose-400";
              } else if (event.type === "TOOL_PINNED") {
                subject = `${event.data.server_name} · pin`;
                detail = event.data.detail ?? event.data.reason ?? "Tool definitions pinned";
                statusLabel = "Pinned";
                dotClass = "bg-emerald-400";
                textClass = "text-emerald-400";
              } else if (event.type === "TOOL_CALL_ALLOWED") {
                subject = `${event.data.server_name} · ${event.data.tool_name}`;
                detail = event.data.reason ?? "Fingerprint verified";
                statusLabel = "Allowed";
                dotClass = "bg-emerald-400";
                textClass = "text-emerald-400";
              } else if (event.type === "CONFIG_DRIFT_DETECTED") {
                subject = `${event.data.server_name} · drift`;
                detail = event.data.detail ?? event.data.reason ?? "Configuration drift detected";
                statusLabel = "Drift";
                dotClass = "bg-amber-400";
                textClass = "text-amber-400";
              } else if (event.type === "RUG_PULL_BLOCKED") {
                subject = `${event.data.server_name}${
                  event.data.tool_name ? ` · ${event.data.tool_name}` : ""
                }`;
                detail = event.data.reason;
                statusLabel = "Blocked";
                dotClass = "bg-rose-400";
                textClass = "text-rose-400";
              } else if (event.type === "APPROVAL_REQUIRED") {
                subject = event.data.tool_name;
                detail = event.data.reason;
                statusLabel = "Held";
                dotClass = "bg-rose-400";
                textClass = "text-rose-400";
              } else if (event.type === "APPROVAL_RESOLVED") {
                subject = `approval · ${event.data.request_id.slice(0, 8)}`;
                detail = `Operator selected ${event.data.decision}`;
                const ok = event.data.decision === "approve";
                statusLabel = ok ? "Allowed" : "Blocked";
                dotClass = ok ? "bg-emerald-400" : "bg-rose-400";
                textClass = ok ? "text-emerald-400" : "text-rose-400";
              } else if (event.type === "SHADOW_UPDATED") {
                subject = "shadow_copy";
                detail = `${event.data.changed_files_count} changed file(s)`;
                statusLabel = "Isolated";
                dotClass = "bg-amber-400";
                textClass = "text-amber-400";
              }

              return (
                <div
                  key={id}
                  className="py-3 grid grid-cols-[64px_180px_1fr_auto] gap-4 items-center text-xs"
                >
                  <span className="font-mono text-zinc-500">{ts}</span>
                  <span className="font-mono text-zinc-200 truncate">{subject}</span>
                  <span className="text-zinc-400 truncate">{detail}</span>
                  <span
                    className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] font-medium ${
                      dotClass.includes("emerald")
                        ? "border-emerald-500/25 bg-emerald-500/10"
                        : dotClass.includes("rose")
                        ? "border-rose-500/25 bg-rose-500/10"
                        : "border-[#f59e0b]/30 bg-[#f59e0b]/10"
                    } ${textClass}`}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} />
                    {statusLabel}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
