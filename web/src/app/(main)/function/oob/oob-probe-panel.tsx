import * as React from "react";
import { Loader2Icon, RadioIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// 盲 SSRF / 盲 XXE 外带探测面板
//
// 服务端把 OOB MCP 的 oob_probe 工具调起来（server/oob_probe.go）：按选的出口
// 注入代理 → 建会话 → 组载荷 → 打请求 → 等回连 → 取外带数据 + 判定。
// 返回的是工具原文（原始请求包 / 原始响应包 / 判定），这里原样展示，方便直接
// 复制进漏洞条目。
// ---------------------------------------------------------------------------

type ProbeKind = "ssrf" | "xxe";

const FIELD =
  "w-full rounded-md border bg-background px-2.5 py-1.5 text-xs outline-none transition-colors focus:border-primary";
const LABEL = "mb-1 block text-[11px] text-muted-foreground";

export function OOBProbePanel({ onDone }: { onDone?: () => void }) {
  const [kind, setKind] = React.useState<ProbeKind>("ssrf");
  const [url, setUrl] = React.useState("");
  const [method, setMethod] = React.useState("GET");
  const [param, setParam] = React.useState("url");
  const [file, setFile] = React.useState("file:///etc/passwd");
  const [exfilEncoding, setExfilEncoding] = React.useState<"raw" | "php_base64">("raw");
  const [egress, setEgress] = React.useState("direct");
  const [vpnID, setVpnID] = React.useState("");
  const [vpnUser, setVpnUser] = React.useState("");
  const [timeout, setTimeout_] = React.useState(30);
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState("");
  const [usedEgress, setUsedEgress] = React.useState("");

  const [vpnList, setVpnList] = React.useState<{
    id: number;
    name: string;
    username?: string;
    enabled?: boolean;
  }[]>([]);

  React.useEffect(() => {
    api
      .vpnList()
      .then((r) => {
        const list = (r as unknown as { profiles?: { id: number; name: string; username?: string; enabled?: boolean }[] })
          .profiles ?? [];
        setVpnList(list);
        if (list.length > 0 && !vpnID) {
          setVpnID(String(list[0].id));
          setVpnUser(list[0].username ?? "");
        }
      })
      .catch(() => setVpnList([]));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const run = async () => {
    if (!url.trim()) {
      toast.error("先填目标接口地址");
      return;
    }
    setBusy(true);
    setResult("");
    try {
      const egressValue =
        egress === "vpn" ? `vpn:${vpnID}:${vpnUser}` : egress;
      const r = await api.oobProbe({
        kind,
        url: url.trim(),
        method: kind === "xxe" ? method || "POST" : method || "GET",
        param: kind === "ssrf" ? param : undefined,
        file: kind === "xxe" ? file : undefined,
        exfil_encoding: kind === "xxe" ? exfilEncoding : undefined,
        timeout,
        egress: egressValue,
        label: kind === "xxe" ? "manual-xxe" : "manual-ssrf",
      });
      setResult(r.result ?? "");
      setUsedEgress(r.egress ?? "");
      toast.success("探测完成");
      onDone?.();
    } catch (e) {
      setResult(e instanceof Error ? e.message : String(e));
      toast.error("探测失败");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="scrollbar-thin min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
      <div className="mx-auto max-w-3xl space-y-4">
        <div className="rounded-md border border-blue-500/30 bg-blue-500/5 px-3 py-2 text-xs text-blue-700 dark:text-blue-300">
          盲 SSRF / 盲 XXE 靠<strong>带外回连</strong>确认：目标把请求发到我们的监听地址，
          我们收到回连即证明目标能出网发起请求。XXE 还能把目标本地文件内容
          （如 <code className="font-mono">file:///etc/passwd</code>）外带回来。
        </div>

        {/* 类型 */}
        <div>
          <span className={LABEL}>探测类型</span>
          <div className="flex gap-2">
            {(
              [
                ["ssrf", "盲 SSRF（URL 参数出网）"],
                ["xxe", "盲 XXE（XML 外部实体）"],
              ] as const
            ).map(([v, label]) => (
              <button
                key={v}
                onClick={() => {
                  setKind(v);
                  setMethod(v === "xxe" ? "POST" : "GET");
                }}
                className={cn(
                  "rounded-md border px-3 py-1.5 text-xs transition-colors",
                  kind === v
                    ? "border-primary bg-primary/10 font-medium text-foreground"
                    : "text-muted-foreground hover:bg-accent",
                )}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* 目标 */}
        <div>
          <label className={LABEL}>目标接口地址</label>
          <input
            className={FIELD}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={kind === "xxe" ? "https://target/api/xml/parse" : "https://target/api/fetch?url="}
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className={LABEL}>方法</label>
            <select className={FIELD} value={method} onChange={(e) => setMethod(e.target.value)}>
              {["GET", "POST", "PUT", "PATCH"].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
          {kind === "ssrf" ? (
            <div>
              <label className={LABEL}>注入的参数名</label>
              <input
                className={FIELD}
                value={param}
                onChange={(e) => setParam(e.target.value)}
                placeholder="url / callback / image_url"
              />
            </div>
          ) : (
            <div>
              <label className={LABEL}>外带读取的文件</label>
              <input
                className={FIELD}
                value={file}
                onChange={(e) => setFile(e.target.value)}
                placeholder="file:///etc/passwd"
              />
            </div>
          )}
        </div>

        {kind === "xxe" ? (
          <div>
            <label className={LABEL}>外带编码</label>
            <select
              className={FIELD}
              value={exfilEncoding}
              onChange={(e) => setExfilEncoding(e.target.value as "raw" | "php_base64")}
            >
              <option value="raw">raw（原样，适合单行文件）</option>
              <option value="php_base64">php_base64（多行文件 / PHP 目标）</option>
            </select>
            <p className="mt-1 text-[11px] text-muted-foreground">
              多行文件（如 /etc/passwd）原样塞进 URL 会把 HTTP 请求打崩 → 用 php_base64。
              另外：Java 的 Xerces 不展开实体值里的参数实体，只能确认盲 XXE、取不到内容。
            </p>
          </div>
        ) : null}

        {/* 出口 */}
        <div>
          <label className={LABEL}>请求出口</label>
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ["direct", "直连（本机 IP）"],
                ["global", "平台全局出口"],
                ["vpn", "VPN 隧道"],
              ] as const
            ).map(([v, label]) => (
              <button
                key={v}
                onClick={() => setEgress(v)}
                className={cn(
                  "rounded-md border px-3 py-1.5 text-xs transition-colors",
                  egress === v
                    ? "border-primary bg-primary/10 font-medium text-foreground"
                    : "text-muted-foreground hover:bg-accent",
                )}
              >
                {label}
              </button>
            ))}
            {egress === "vpn" ? (
              <>
                <select
                  className={cn(FIELD, "w-auto")}
                  value={vpnID}
                  onChange={(e) => {
                    setVpnID(e.target.value);
                    const p = vpnList.find((x) => String(x.id) === e.target.value);
                    setVpnUser(p?.username ?? "");
                  }}
                >
                  {vpnList.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                      {p.username ? `（${p.username}）` : ""}
                    </option>
                  ))}
                  {vpnList.length === 0 ? <option value="">没有可用的 VPN 配置</option> : null}
                </select>
                <input
                  className={cn(FIELD, "w-auto")}
                  value={vpnUser}
                  onChange={(e) => setVpnUser(e.target.value)}
                  placeholder="账号（每项目一个）"
                />
              </>
            ) : null}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="w-32">
            <label className={LABEL}>等待回连（秒）</label>
            <input
              className={FIELD}
              type="number"
              min={5}
              max={300}
              value={timeout}
              onChange={(e) => setTimeout_(Number(e.target.value) || 30)}
            />
          </div>
          <button
            onClick={() => void run()}
            disabled={busy}
            className={cn(
              "mt-5 inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-4 text-xs font-medium text-primary-foreground transition-opacity",
              busy && "opacity-60",
            )}
          >
            {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <ZapIcon className="size-3.5" />}
            开始探测
          </button>
          {usedEgress ? (
            <span className="mt-5 inline-flex items-center gap-1 text-[11px] text-muted-foreground">
              <RadioIcon className="size-3" />
              出口：{usedEgress || "直连"}
            </span>
          ) : null}
        </div>

        {result ? (
          <div>
            <div className={cn(LABEL, "mt-2")}>探测结果（原始请求 / 原始响应 / 判定）</div>
            <pre className="scrollbar-thin max-h-[520px] overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-3 font-mono text-[11px] leading-relaxed">
              {result}
            </pre>
          </div>
        ) : null}
      </div>
    </div>
  );
}
