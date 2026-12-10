import type { SummaryRow } from "./store";

const numbers = new Intl.NumberFormat("en-US");
const rates = new Intl.NumberFormat("en-US", { style: "percent", maximumFractionDigits: 1 });

export function escapeHtml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function rate(passed: number, total: number): string {
  return total ? rates.format(passed / total) : "—";
}

export function dashboard(rows: SummaryRow[], days: number, coverage: string): string {
  const totals = { messages: 0, passed: 0, quarantined: 0, rejected: 0 };
  const domains = new Map<string, SummaryRow[]>();
  for (const row of rows) {
    totals.messages += row.messages;
    totals.passed += row.dmarc_pass;
    totals.quarantined += row.quarantined;
    totals.rejected += row.rejected;
    if (!domains.has(row.policy_domain)) domains.set(row.policy_domain, []);
    domains.get(row.policy_domain)!.push(row);
  }
  const metrics = [
    ["Messages", numbers.format(totals.messages)],
    ["DMARC pass rate", rate(totals.passed, totals.messages)],
    ["Quarantined", numbers.format(totals.quarantined)],
    ["Rejected", numbers.format(totals.rejected)],
  ];
  const cards = Array.from(domains, ([domain, records]) => `
    <section class="domain"><h3>${escapeHtml(domain)}</h3>
    <div class="scroll" role="region" aria-label="Sending sources for ${escapeHtml(domain)}" tabindex="0">
    <table><thead><tr><th scope="col">Provider / From domain</th><th scope="col">Messages</th>
    <th scope="col">DMARC pass</th><th scope="col">DKIM aligned</th><th scope="col">SPF aligned</th>
    <th scope="col">Quarantined</th><th scope="col">Rejected</th></tr></thead><tbody>
    ${records.map(r => `<tr><th scope="row">${escapeHtml(r.source_provider ?? "Unknown source")}
    <small>${escapeHtml(r.header_from ?? "Unknown From domain")}</small></th>
    <td>${numbers.format(r.messages)}</td><td>${rate(r.dmarc_pass, r.messages)}</td>
    <td>${rate(r.dkim_aligned, r.messages)}</td><td>${rate(r.spf_aligned, r.messages)}</td>
    <td>${numbers.format(r.quarantined)}</td><td>${numbers.format(r.rejected)}</td></tr>`).join("")}
    </tbody></table></div></section>`).join("");
  const periods = [...new Set([7, 30, 90, days])].sort((a, b) => a - b);
  return page("DMARC reports", `<div class="top"><h1>DMARC reports</h1><nav aria-label="Reporting period">
  ${periods.map(n => `<a href="/?days=${n}"${n === days ? ' aria-current="page"' : ""}>${n} days</a>`).join("")}</nav></div>
  <dl>${metrics.map(([title, value]) => `<div><dt>${title}</dt><dd>${value}</dd></div>`).join("")}</dl>
  ${coverage}
  <div class="section-title"><h2>Sending sources by policy domain</h2><a href="/summary?days=${days}">View JSON</a></div>
  ${cards || `<section class="empty"><strong>No report records in the last ${days} days</strong><p>Sending sources appear here when aggregate reports arrive for this period.</p></section>`}
`);
}

export function page(title: string, content: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title>
  <style>
  *{box-sizing:border-box}body{margin:0;background:#f5f7f4;color:#19332f;font:16px/1.5 Inter,system-ui,sans-serif}
  header{background:#103c34;color:#fff}header div,main{max-width:1240px;margin:auto;padding:0 clamp(18px,5vw,64px)}
  header div{display:flex;align-items:center;gap:.7rem;height:58px;font-weight:650}
  .mark{width:20px;height:16px;border:2px solid #89d9b5;border-radius:3px;position:relative}
  .mark:after{content:"";position:absolute;left:3px;top:-3px;width:8px;height:8px;border:solid #89d9b5;border-width:0 2px 2px 0;transform:rotate(45deg)}
  main{padding-top:clamp(26px,5vw,60px);padding-bottom:64px}.top,.section-title{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
  h1,h2,h3,p{margin:0}h1{font-size:clamp(2rem,5vw,3.45rem);letter-spacing:-.055em;line-height:1.14}
  nav{display:flex;gap:3px;border:1px solid #ccd6cf;border-radius:9px;padding:4px;background:white}
  a{color:#246656}nav a{padding:6px 11px;border-radius:5px;color:#384e47;text-decoration:none;font-size:.9rem}
  nav a[aria-current]{background:#155848;color:white}a:focus-visible,.scroll:focus-visible{outline:3px solid #237b68;outline-offset:2px}
  dl{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#ced9d0;border:1px solid #ced9d0;border-radius:12px;overflow:hidden;margin:26px 0 38px}
  dl div{background:white;padding:clamp(15px,2.2vw,30px)}dt,small,thead{color:#47615a}dd{margin:6px 0 0;font-weight:630;font-size:clamp(1.7rem,4vw,2.65rem);letter-spacing:-.05em;color:#174e41}
  h2{font-size:1.4rem;letter-spacing:-.03em}.section-title a{font-size:.88rem}.domain,.empty{margin-top:16px;border:1px solid #d3dcd6;border-radius:10px;background:white;overflow:hidden}
  h3{padding:14px 19px;background:#e9f0eb;font-size:1.05rem;overflow-wrap:anywhere}.scroll{overflow-x:auto}
  table{width:100%;border-collapse:collapse;text-align:right;font-variant-numeric:tabular-nums;font-size:.88rem}
  th,td{padding:12px;white-space:nowrap;border-bottom:1px solid #e5ebe6}thead th{font-weight:550;font-size:.79rem}
  th:first-child{text-align:left;padding-left:19px}tbody th{white-space:normal;overflow-wrap:anywhere;min-width:150px}small{display:block;font-weight:400}
  tbody tr:last-child>*{border:0}.empty{padding:32px}.empty p{color:#47615a;margin-top:4px}
  @media(max-width:700px){dl{grid-template-columns:repeat(2,1fr)}.top{align-items:flex-start;flex-direction:column}.empty{padding:20px}}
  .block{margin:32px 0}.domain p,.detail{padding:14px 19px}.detail p{margin:5px 0;padding:0}.detail{overflow-wrap:anywhere}
  .detail h4{margin:14px 0 3px}.back{display:inline-block;margin-bottom:18px}.pager{margin:18px 0}
  </style></head><body><header><div><span class="mark" aria-hidden="true"></span>Email authentication</div></header>
  <main>${content}</main></body></html>`;
}
