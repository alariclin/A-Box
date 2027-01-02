"use strict";
const K=["login","note","token","go","bad","overview","users","certs","cap","regs","ucount","soft","name","core","quota","used","expire","state","on","disabled","blocked","never","path","days","unknown","logout","enf","obs","uns","capAuth","capQuota","capTraffic","capIp","add","actions","dis","en","del","reset","exp","limit","conf","cancel","preview","subr","subv","close","done","nameph","tagph","quotaph","stats","up","down","period","online","kick","kickwarn","statnote","capNote"];
const T={"zh":["登录","粘贴一次性 enroll 令牌（10 分钟）。","enroll 令牌","进入面板","令牌无效或已过期","状态总览","用户","证书","能力说明","注册表","用户数","软强制：超限/到期约 5 分钟内封禁，非立即断开。","用户","核心/标签","配额 GB","已用 GB","到期","状态","正常","已停用","已封禁","不限","证书","剩余天数","未知","退出","已强制","仅观测","不支持","登录与会话","配额 / 到期封禁（约 5 分钟生效）","流量统计","IP 数量限制 / HWID 绑定","新增用户","操作","停用","启用","删除","重置凭据","导出链接","改配额","确认执行","取消","变更预览（旧 → 新）","轮换订阅令牌","撤销订阅令牌","关闭并清除","完成","新用户名","标签 tag","配额 GB（0=不限）","统计与在线","上行 GB","下行 GB","周期","在线","踢下线","警告：kick 只断一条、可重连；封禁靠停用+重启。离线不 kick。","5 分钟刷新。IP 仅观测（>3 高亮）；HWID/sing-box 统计不支持。","逐协议能力"],
"zh-tw":["登入","貼上一次性 enroll 令牌（10 分鐘）。","enroll 令牌","進入面板","令牌無效或已過期","狀態總覽","用戶","憑證","能力說明","註冊表","用戶數","軟強制：超限/到期約 5 分鐘內封禁，非立即斷開。","用戶","核心/標籤","配額 GB","已用 GB","到期","狀態","正常","已停用","已封禁","不限","憑證","剩餘天數","未知","退出","已強制","僅觀測","不支援","登入與會話","配額 / 到期封禁（約 5 分鐘生效）","流量統計","IP 數量限制 / HWID 綁定","新增用戶","操作","停用","啟用","刪除","重置憑據","匯出連結","改配額","確認執行","取消","變更預覽（舊 → 新）","輪換訂閱令牌","撤銷訂閱令牌","關閉並清除","完成","新用戶名","標籤 tag","配額 GB（0=不限）","統計與在線","上行 GB","下行 GB","週期","在線","踢下線","警告：kick 只斷一條、可重連；封禁靠停用+重啟。","5 分鐘刷新。IP 僅觀測（>3 高亮）；HWID/sing-box 統計不支援。","逐協議能力"],
"en":["Sign in","Paste a one-time enroll token (10 min).","enroll token","Open panel","Invalid or expired token","Overview","Users","Certificates","Capabilities","Registries","Users","Soft enforcement: blocked within ~5 min after limit, not instant.","User","Core / tag","Quota GB","Used GB","Expires","State","Active","Disabled","Blocked","Unlimited","Certificate","Days left","Unknown","Sign out","Enforced","Observed only","Unsupported","Login & sessions","Quota / expiry blocking (~5 min)","Traffic statistics","IP-count limit / HWID binding","Add user","Actions","Disable","Enable","Delete","Reset credential","Export links","Set quota","Confirm","Cancel","Preview (old → new)","Rotate sub token","Revoke sub token","Close & clear","Done","new user name","tag","quota GB (0=unlimited)","Stats & online","Up GB","Down GB","Period","Online","Kick","Warning: kick drops one connection, may reconnect; blocking is disable+restart.","5-min refresh. IPs observed (>3 highlighted); HWID/sing-box stats unsupported.","Per-protocol capability"],
"ja":["ログイン","ワンタイム enroll トークンを貼り付け（10分）。","enroll トークン","パネルを開く","トークンが無効または期限切れ","概要","ユーザー","証明書","機能の説明","レジストリ","ユーザー数","ソフト強制：超過・期限後約5分で遮断、即時切断ではない。","ユーザー","コア/タグ","クォータ GB","使用 GB","期限","状態","有効","無効化","遮断中","無制限","証明書","残り日数","不明","ログアウト","強制","観測のみ","未対応","ログインとセッション","クォータ/期限の遮断（約5分）","トラフィック統計","IP数制限 / HWID バインド","ユーザー追加","操作","無効化","有効化","削除","資格リセット","リンク出力","クォータ変更","実行確認","取消","変更プレビュー（旧→新）","購読トークン更新","購読トークン失効","閉じて消去","完了","新しいユーザー名","タグ","クォータ GB（0=無制限）","統計とオンライン","上り GB","下り GB","期間","オンライン","キック","警告：kick は1接続のみ・再接続可。遮断は無効化+再起動。","5分更新。IP 観測のみ（3超強調）；HWID/sing-box 統計未対応。","プロトコル別能力"],
"ru":["Вход","Вставьте одноразовый enroll-токен (10 мин).","enroll-токен","Открыть панель","Недействительный или просроченный токен","Обзор","Пользователи","Сертификаты","Возможности","Реестры","Пользователи","Мягкое принуждение: блок в течение ~5 мин, не мгновенно.","Пользователь","Ядро / тег","Квота ГБ","Использовано ГБ","Истекает","Состояние","Активен","Отключён","Заблокирован","Безлимит","Сертификат","Осталось дней","Неизвестно","Выйти","Принудительно","Только наблюдение","Не поддерживается","Вход и сессии","Блокировка по квоте/сроку (~5 мин)","Статистика трафика","Лимит IP / привязка HWID","Добавить","Действия","Отключить","Включить","Удалить","Сброс пароля","Экспорт ссылок","Квота","Подтвердить","Отмена","Предпросмотр (было → станет)","Обновить sub-токен","Отозвать sub-токен","Закрыть и очистить","Готово","имя пользователя","тег","квота ГБ (0=безлимит)","Статистика и онлайн","Вверх ГБ","Вниз ГБ","Период","Онлайн","Кик","Внимание: kick — одно соединение, переподключение возможно; блок — отключение+перезапуск.","Обновление 5 мин. IP только наблюдение (>3 подсветка); HWID нет; sing-box статистика по пользователям нет.","Возможности по протоколам"],
"fa":["ورود","توکن enroll یک‌بارمصرف را بچسبانید (۱۰ دقیقه).","توکن enroll","باز کردن پنل","توکن نامعتبر یا منقضی","نمای کلی","کاربران","گواهی‌ها","قابلیت‌ها","رجیستری‌ها","کاربران","اجرای نرم: مسدودی حدود ۵ دقیقه پس از عبور، نه فوری.","کاربر","هسته/برچسب","سهمیه GB","مصرف GB","انقضا","وضعیت","فعال","غیرفعال","مسدود","نامحدود","گواهی","روز باقی‌مانده","نامشخص","خروج","اجباری","فقط مشاهده","پشتیبانی نمی‌شود","ورود و نشست","مسدودسازی سهمیه/انقضا (~۵ دقیقه)","آمار ترافیک","محدودیت IP / اتصال HWID","افزودن کاربر","عملیات","غیرفعال","فعال","حذف","بازنشانی اعتبار","خروجی پیوند","سهمیه","تأیید اجرا","لغو","پیش‌نمایش (قدیم ← جدید)","چرخش توکن اشتراک","لغو توکن اشتراک","بستن و پاک‌کردن","انجام شد","نام کاربر جدید","برچسب","سهمیه GB (۰=نامحدود)","آمار و آنلاین","آپلود GB","دانلود GB","دوره","آنلاین","قطع اتصال","هشدار: kick یک اتصال، قابل اتصال مجدد؛ مسدودی با غیرفعال+راه‌اندازی.","تازه‌سازی ۵ دقیقه. IP فقط مشاهده (>۳ برجسته)؛ HWID نه؛ آمار sing-box نه.","قابلیت هر پروتکل"]};
let role = "viewer";
let pending = null;
let lang = new URLSearchParams(location.search).get("lang") || "zh";
if (!T[lang]) lang = "zh";
const $ = id => document.getElementById(id);
function t(k){ const i=K.indexOf(k); return (T[lang]||T.zh)[i] || T.zh[i] || k; }
function el(tag, text, cls){ const e=document.createElement(tag); if(text!=null)e.textContent=text; if(cls)e.className=cls; return e; }
function csrf(){ const m=document.cookie.match(/(?:^|; )a-ui-csrf=([^;]*)/); return m?m[1]:""; }
async function api(path, opts){
  opts = opts || {}; opts.headers = Object.assign({"X-AUI-CSRF": csrf()}, opts.headers||{});
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
}
function applyText(){
  document.documentElement.lang = lang;
  $("lang").value = lang;
  $("login-title").textContent = t("login");
  $("login-note").textContent = t("note");
  $("token").placeholder = t("token");
  $("login-btn").textContent = t("go");
  $("h-overview").textContent = t("overview");
  $("h-users").textContent = t("users");
  $("h-certs").textContent = t("certs");
  $("h-stats").textContent = t("stats");
  const navKeys = ["overview","users","stats","certs","cap"];
  document.querySelectorAll("#nav button").forEach((b,i) => b.textContent = t(navKeys[i]));
  $("h-cap").textContent = t("cap");
  $("soft-note").textContent = t("soft");
  $("logout").textContent = t("logout");
  $("add-btn").textContent = t("add");
  $("a-name").placeholder = t("nameph");
  $("a-tag").placeholder = t("tagph");
  $("a-quota").placeholder = t("quotaph");
  $("h-preview").textContent = t("preview");
  $("confirm-btn").textContent = t("conf");
  $("cancel-btn").textContent = t("cancel");
  $("h-export").textContent = t("exp");
  $("export-close").textContent = t("close");
}
function table(head, rows){
  const tb = el("table"); const tr = el("tr");
  head.forEach(h => tr.appendChild(el("th", h)));
  tb.appendChild(tr);
  if (!rows.length){ const row=el("tr"); const td=el("td","—","muted"); td.colSpan=head.length; row.appendChild(td); tb.appendChild(row); }
  rows.forEach(r => { const row = el("tr");
    if (r.alert) row.className = "alert";
    r.forEach(c => { const td = el("td");
      if (c && c.tag) { const s = el("span", c.text, "tag " + c.cls); td.appendChild(s); }
      else if (c && c.btns) { td.className = "act";
        c.btns.forEach(b => { const btn = el("button", b[2] ? "" : b[0], b[2] || "");
          if (b[2]) { btn.setAttribute("role","switch");
            btn.setAttribute("aria-checked", b[3] ? "true" : "false");
            btn.title = b[0]; btn.setAttribute("aria-label", b[0]); }
          btn.addEventListener("click", b[1]); td.appendChild(btn); }); }
      else if (c && c.bar != null) td.textContent = Math.round(c.bar) + "%";
      else td.textContent = c == null ? "" : String(c);
      row.appendChild(td); });
    tb.appendChild(row); });
  return tb;
}
async function load(){
  document.body.setAttribute("aria-busy","true");
  let status;
  try { status = await api("/api/status"); }
  catch(e){ document.body.removeAttribute("aria-busy"); $("login").hidden = false; $("panel").hidden = true; $("logout").hidden = true; return; }
  document.body.removeAttribute("aria-busy"); $("login").hidden = true; $("panel").hidden = false; $("logout").hidden = false;
  role = status.role || "viewer";
  $("role").textContent = role;
  $("addbox").hidden = role === "viewer";
  const ov = $("overview"); ov.textContent = "";
  const kv = el("div", null, "kv");
  [[status.registries, t("regs")],[status.users, t("ucount")]].forEach(pair => {
    const d = el("div"); d.appendChild(el("b", String(pair[0])));
    d.appendChild(el("span", pair[1])); kv.appendChild(d);
  });
  ov.appendChild(kv);
  const users = (await api("/api/users")).users || [];
  const urows = users.map(u => {
    const used = ((u.used_up||0) + (u.used_down||0)) / 1073741824;
    const state = u.blocked ? {tag:1,text:t("blocked")+" ("+u.blocked+")",cls:"red"}
      : u.disabled ? {tag:1,text:t("disabled"),cls:"yellow"}
      : {tag:1,text:t("on"),cls:"green"};
    const row = [u.name, (u.core||"") + " / " + (u.tag||""),
      u.quota_gb ? String(u.quota_gb) : t("never"), used.toFixed(2),
      u.expire_at ? new Date(u.expire_at*1000).toLocaleDateString() : t("never"), state];
    if (role !== "viewer") row.push({btns: userBtns(u)});
    return row;
  });
  const u = $("users"); u.textContent = "";
  const head = [t("name"),t("core"),t("quota"),t("used"),t("expire"),t("state")];
  if (role !== "viewer") head.push(t("actions"));
  u.appendChild(table(head, urows));
  const certs = (await api("/api/certs")).certs || [];
  const crows = certs.map(c => [c.path,
    c.days_remaining == null ? t("unknown")
      : {tag:1, text:String(c.days_remaining),
         cls: c.days_remaining < 7 ? "red" : c.days_remaining < 30 ? "yellow" : "blue"}]);
  const c = $("certs"); c.textContent = "";
  c.appendChild(table([t("path"), t("days")], crows));
  const stats = await api("/api/stats").catch(() => ({users:[]}));
  const gb = n => ((n||0)/1073741824).toFixed(2);
  const lab = v => v === "enforced" || v === "enforced-soft"
    ? {tag:1,text:t("enf"),cls:"green"}
    : v === "observed" ? {tag:1,text:t("obs"),cls:"yellow"}
    : {tag:1,text:t("uns"),cls:"red"};
  const srows = (stats.users || []).map(u => {
    const c = u.capability || [];
    const pct = u.quota_gb ? ((u.used_up||0)+(u.used_down||0))*100/(u.quota_gb*1073741824) : null;
    const row = [u.name, (u.core||"") + " / " + (u.tag||""),
      c[0] === "unsupported" ? t("uns") : gb(u.used_up),
      c[0] === "unsupported" ? t("uns") : gb(u.used_down),
      u.quota_gb ? String(u.quota_gb) : t("never"),
      pct == null ? "" : {bar:pct},
      u.period || "",
      u.online == null ? (c[2] === "unsupported" ? t("uns") : t("unknown")) : String(u.online) +
        (u.ips && u.ips.length ? " (" + u.ips.join(", ") + ")" : ""),
      lab(c[0]), lab(c[1]), lab(c[2])];
    row.alert = !!u.ip_alert;
    return row;
  });
  const st = $("stats"); st.textContent = "";
  st.appendChild(table([t("name"),t("core"),t("up"),t("down"),t("quota"),"%",
    t("period"),t("online"),t("capTraffic"),t("capQuota"),"Online"], srows));
  $("stats-note").textContent = t("statnote") + " " + t("soft") +
    ((stats.source_notes||[]).length ? " " + stats.source_notes.join("; ") : "");
  const cap = $("cap"); cap.textContent = "";
  const seen = {};
  (stats.users || []).forEach(u => { if (!seen[u.core]) seen[u.core] = u.capability || []; });
  const caprows = [[t("capAuth"), {tag:1,text:t("enf"),cls:"green"}]];
  Object.keys(seen).forEach(core => {
    const c = seen[core];
    [["capTraffic",c[0]],["capQuota",c[1]],["online",c[2]],["kick",c[3]]]
      .forEach(x => caprows.push([core + " · " + t(x[0]), lab(x[1])]));
  });
  caprows.push([t("capIp"), {tag:1,text:t("obs") + " / " + t("uns"),cls:"yellow"}]);
  cap.appendChild(table([t("capNote"), ""], caprows));
}
$("login-btn").addEventListener("click", async () => {
  $("login-err").textContent = "";
  try {
    await api("/api/login", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify({token: $("token").value.trim()})});
    $("token").value = "";
    load();
  } catch(e){ $("login-err").textContent = t("bad"); }
});
$("logout").addEventListener("click", async () => {
  try { await api("/api/logout", {method:"POST",
    headers:{"Content-Type":"application/json"}, body:"{}"}); } catch(e){}
  load();
});
$("lang").addEventListener("change", () => {
  lang = $("lang").value; applyText(); load();
});

function idem(){ return (crypto.randomUUID ? crypto.randomUUID()
  : Date.now() + "-" + Math.random().toString(16).slice(2)); }
function preview(op, args, lines){
  pending = {op: op, args: args, idem: idem()};
  const d = $("diff"); d.textContent = "";
  lines.forEach(l => d.appendChild(el("p", l)));
  $("confirmbox").hidden = false;
  $("confirmbox").scrollIntoView();
}
async function writeOp(op, args, key){
  const r = await fetch("/api/op", {method:"POST",
    headers:{"Content-Type":"application/json","X-AUI-CSRF":csrf()},
    body: JSON.stringify({op:op, args:args, idem:key || idem()})});
  const v = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(v.error || String(r.status));
  return v;
}
function showExport(v){
  const box = $("export"); box.textContent = "";
  (v.links || []).forEach(l => {
    box.appendChild(el("p", l.name + " · " + l.kind + " · " + l.fidelity +
      (l.omissions && l.omissions.length ? " (" + l.omissions.join(", ") + ")" : "")));
    if (l.link) {
      const ta = el("textarea"); ta.readOnly = true; ta.rows = 2; ta.value = l.link;
      box.appendChild(ta);
      if (l.qr && l.qr.length) { const img = el("img", null, "qr");
        img.alt = "QR";
        let d = ""; const n = l.qr.length;
        l.qr.forEach((row, y) => { for (let x = 0; x < n; x++)
          if (row[x] === "1") d += "M" + (x+4) + " " + (y+4) + "h1v1h-1z"; });
        const svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 " +
          (n+8) + " " + (n+8) + "'><rect width='" + (n+8) + "' height='" +
          (n+8) + "' fill='#fff'/><path d='" + d + "' fill='#000'/></svg>";
        img.src = "data:image/svg+xml;utf8," + encodeURIComponent(svg);
        box.appendChild(img); }
    }
  });
  if (v.extra && v.extra.sub_token)
    box.appendChild(el("p", "sub_token: " + v.extra.sub_token));
  $("exportbox").hidden = false;
  $("exportbox").scrollIntoView();
}
function userBtns(u){
  const base = {core:u.core, tag:u.tag, name:u.name};
  const btns = [
    [t("limit"), () => {
      const q = prompt(t("quota"), u.quota_gb || 0);
      if (q === null) return;
      preview("user.set_limit", Object.assign({}, base, {kind:"quota", value:Number(q)}),
        [u.name + " " + t("quota") + ": " + (u.quota_gb || t("never")) + " → " + q, t("soft")]);
    }],
    [u.disabled ? t("en") : t("dis"), () =>
      preview(u.disabled ? "user.enable" : "user.disable", base,
        [u.name + " " + t("state") + ": " + (u.disabled ? t("disabled") : t("on")) +
         " → " + (u.disabled ? t("on") : t("disabled")), t("soft")]), "sw", !u.disabled],
    [t("exp"), async () => {
      try { showExport(await writeOp("user.export", base)); }
      catch(e){ $("msg").textContent = e.message; }
    }]
  ];
  if (u.core === "hy2") {
    btns.push([t("kick"), () =>
      preview("user.kick", Object.assign({}, base, {confirm:true}),
        [u.name + ": " + t("kick"), t("kickwarn")])]);
  }
  if (role === "owner") {
    btns.push([t("reset"), () =>
      preview("user.reset_credential", Object.assign({}, base, {confirm:true}),
        [u.name + ": " + t("reset")])]);
    btns.push([t("subr"), () =>
      preview("user.sub_token", Object.assign({}, base, {action:"rotate", confirm:true}),
        [u.name + ": " + t("subr")])]);
    btns.push([t("subv"), () =>
      preview("user.sub_token", Object.assign({}, base, {action:"revoke", confirm:true}),
        [u.name + ": " + t("subv")])]);
    btns.push([t("del"), () =>
      preview("user.remove", Object.assign({}, base, {confirm:true}),
        [u.name + ": " + t("del") + " (" + u.core + "/" + u.tag + ")"])]);
  }
  return btns;
}
$("add-btn").addEventListener("click", () => {
  const args = {core:$("a-core").value.trim(), tag:$("a-tag").value.trim(),
    protocol:$("a-proto").value.trim(), name:$("a-name").value.trim(),
    quota_gb:Number($("a-quota").value || 0)};
  preview("user.add", args, [t("add") + ": " + args.name + " (" +
    args.core + "/" + args.tag + " " + args.protocol + ") " +
    t("quota") + " → " + (args.quota_gb || t("never")), t("soft")]);
});
$("cancel-btn").addEventListener("click", () => {
  pending = null; $("confirmbox").hidden = true;
});
$("confirm-btn").addEventListener("click", async () => {
  if (!pending) return;
  const job = pending; pending = null; $("confirmbox").hidden = true;
  try {
    const v = await writeOp(job.op, job.args, job.idem);
    $("msg").textContent = t("done") + ": " + ((v.notes || []).join("; "));
    if (v.extra && v.extra.sub_token) showExport({links:[], extra:v.extra});
    load();
  } catch(e){ $("msg").textContent = e.message; }
});
$("export-close").addEventListener("click", () => {
  $("export").textContent = ""; $("exportbox").hidden = true;
});
document.querySelectorAll("#nav button").forEach(b =>
  b.addEventListener("click", () => {
    document.querySelectorAll("#nav button").forEach(x => x.classList.remove("on"));
    b.classList.add("on");
    const sec = $(b.dataset.sec);
    if (sec) sec.scrollIntoView({behavior:"smooth"});
  }));
applyText();
load();
setInterval(() => { if (!$("panel").hidden) load(); }, 300000);

$("rail").addEventListener("click", () => document.body.classList.toggle("rail"));
$("dens").addEventListener("click", () => document.body.classList.toggle("compact"));
const cmdActs = () => {
  const a = [...document.querySelectorAll("#nav button")].map(b =>
    [b.textContent, () => b.click()]);
  a.push(["☰", () => $("rail").click()], ["⇕", () => $("dens").click()],
    [t("logout"), () => $("logout").click()]);
  return a;
};
function cmdShow(){
  const box = $("cmd"), list = $("cmd-list"), q = $("cmd-q");
  box.hidden = false; q.value = ""; list.textContent = "";
  cmdActs().forEach(x => { const b = el("button", x[0]);
    b.addEventListener("click", () => { box.hidden = true; x[1](); });
    list.appendChild(b); });
  q.focus();
}
$("cmd-q").addEventListener("input", e => {
  const v = e.target.value.toLowerCase();
  [...$("cmd-list").children].forEach(b =>
    b.hidden = !b.textContent.toLowerCase().includes(v));
});
$("cmd-q").addEventListener("keydown", e => {
  if (e.key === "Enter"){ const b = [...$("cmd-list").children].find(x => !x.hidden);
    if (b) b.click(); }
  if (e.key === "ArrowDown"){ const b = [...$("cmd-list").children].find(x => !x.hidden);
    if (b) b.focus(); }
});
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k"){
    e.preventDefault(); $("cmd").hidden ? cmdShow() : $("cmd").hidden = true; }
  if (e.key === "Escape") $("cmd").hidden = true;
});
addEventListener("unhandledrejection", () => { const m = $("msg");
  if (m){ m.textContent = t("bad"); m.className = "bad"; } });
