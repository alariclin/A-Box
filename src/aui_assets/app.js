"use strict";
const T = {
"zh":{login:"登录",note:"在本机终端生成一次性 enroll 令牌后粘贴到这里。令牌 10 分钟有效、只能用一次。",token:"enroll 令牌",go:"进入面板",bad:"令牌无效或已过期",overview:"状态总览",users:"用户",certs:"证书",cap:"能力说明",regs:"注册表",ucount:"用户数",soft:"配额与到期为软强制：超限或到期后约 5 分钟内由守卫封禁，不是立即断开。",name:"用户",core:"核心/标签",quota:"配额 GB",used:"已用 GB",expire:"到期",state:"状态",on:"正常",disabled:"已停用",blocked:"已封禁",never:"不限",path:"证书",days:"剩余天数",unknown:"未知",logout:"退出",enf:"已强制",obs:"仅观测",uns:"不支持",capAuth:"登录与会话（enroll 令牌、角色、审计）",capQuota:"配额 / 到期封禁（约 5 分钟生效）",capTraffic:"流量统计",capIp:"IP 数量限制 / HWID 绑定",add:"新增用户",actions:"操作",dis:"停用",en:"启用",del:"删除",reset:"重置凭据",exp:"导出链接",limit:"改配额",conf:"确认执行",cancel:"取消",preview:"变更预览（旧 → 新）",subr:"轮换订阅令牌",subv:"撤销订阅令牌",close:"关闭并清除",done:"完成",nameph:"新用户名",tagph:"标签 tag",quotaph:"配额 GB（0=不限）"},
"zh-tw":{login:"登入",note:"在本機終端產生一次性 enroll 令牌後貼到這裡。令牌 10 分鐘有效、只能用一次。",token:"enroll 令牌",go:"進入面板",bad:"令牌無效或已過期",overview:"狀態總覽",users:"用戶",certs:"憑證",cap:"能力說明",regs:"註冊表",ucount:"用戶數",soft:"配額與到期為軟強制：超限或到期後約 5 分鐘內由守衛封禁，不是立即斷開。",name:"用戶",core:"核心/標籤",quota:"配額 GB",used:"已用 GB",expire:"到期",state:"狀態",on:"正常",disabled:"已停用",blocked:"已封禁",never:"不限",path:"憑證",days:"剩餘天數",unknown:"未知",logout:"退出",enf:"已強制",obs:"僅觀測",uns:"不支援",capAuth:"登入與會話（enroll 令牌、角色、審計）",capQuota:"配額 / 到期封禁（約 5 分鐘生效）",capTraffic:"流量統計",capIp:"IP 數量限制 / HWID 綁定",add:"新增用戶",actions:"操作",dis:"停用",en:"啟用",del:"刪除",reset:"重置憑據",exp:"匯出連結",limit:"改配額",conf:"確認執行",cancel:"取消",preview:"變更預覽（舊 → 新）",subr:"輪換訂閱令牌",subv:"撤銷訂閱令牌",close:"關閉並清除",done:"完成",nameph:"新用戶名",tagph:"標籤 tag",quotaph:"配額 GB（0=不限）"},
"en":{login:"Sign in",note:"Generate a one-time enroll token in the local terminal and paste it here. Valid 10 minutes, single use.",token:"enroll token",go:"Open panel",bad:"Invalid or expired token",overview:"Overview",users:"Users",certs:"Certificates",cap:"Capabilities",regs:"Registries",ucount:"Users",soft:"Quota and expiry are soft enforcement: the guard blocks within about 5 minutes after the limit, not an instant disconnect.",name:"User",core:"Core / tag",quota:"Quota GB",used:"Used GB",expire:"Expires",state:"State",on:"Active",disabled:"Disabled",blocked:"Blocked",never:"Unlimited",path:"Certificate",days:"Days left",unknown:"Unknown",logout:"Sign out",enf:"Enforced",obs:"Observed only",uns:"Unsupported",capAuth:"Login & sessions (enroll token, roles, audit)",capQuota:"Quota / expiry blocking (~5 min)",capTraffic:"Traffic statistics",capIp:"IP-count limit / HWID binding",add:"Add user",actions:"Actions",dis:"Disable",en:"Enable",del:"Delete",reset:"Reset credential",exp:"Export links",limit:"Set quota",conf:"Confirm",cancel:"Cancel",preview:"Preview (old → new)",subr:"Rotate sub token",subv:"Revoke sub token",close:"Close & clear",done:"Done",nameph:"new user name",tagph:"tag",quotaph:"quota GB (0=unlimited)"},
"ja":{login:"ログイン",note:"ローカル端末でワンタイム enroll トークンを生成し、ここに貼り付けてください。10分間・1回のみ有効。",token:"enroll トークン",go:"パネルを開く",bad:"トークンが無効または期限切れ",overview:"概要",users:"ユーザー",certs:"証明書",cap:"機能の説明",regs:"レジストリ",ucount:"ユーザー数",soft:"クォータと期限はソフト強制です：超過・期限後約5分以内にガードが遮断します。即時切断ではありません。",name:"ユーザー",core:"コア/タグ",quota:"クォータ GB",used:"使用 GB",expire:"期限",state:"状態",on:"有効",disabled:"無効化",blocked:"遮断中",never:"無制限",path:"証明書",days:"残り日数",unknown:"不明",logout:"ログアウト",enf:"強制",obs:"観測のみ",uns:"未対応",capAuth:"ログインとセッション（enroll、ロール、監査）",capQuota:"クォータ/期限の遮断（約5分）",capTraffic:"トラフィック統計",capIp:"IP数制限 / HWID バインド",add:"ユーザー追加",actions:"操作",dis:"無効化",en:"有効化",del:"削除",reset:"資格リセット",exp:"リンク出力",limit:"クォータ変更",conf:"実行確認",cancel:"取消",preview:"変更プレビュー（旧→新）",subr:"購読トークン更新",subv:"購読トークン失効",close:"閉じて消去",done:"完了",nameph:"新しいユーザー名",tagph:"タグ",quotaph:"クォータ GB（0=無制限）"},
"ru":{login:"Вход",note:"Создайте одноразовый enroll-токен в локальном терминале и вставьте сюда. Действует 10 минут, один раз.",token:"enroll-токен",go:"Открыть панель",bad:"Недействительный или просроченный токен",overview:"Обзор",users:"Пользователи",certs:"Сертификаты",cap:"Возможности",regs:"Реестры",ucount:"Пользователи",soft:"Квота и срок — мягкое принуждение: страж блокирует в течение ~5 минут после превышения, не мгновенное отключение.",name:"Пользователь",core:"Ядро / тег",quota:"Квота ГБ",used:"Использовано ГБ",expire:"Истекает",state:"Состояние",on:"Активен",disabled:"Отключён",blocked:"Заблокирован",never:"Безлимит",path:"Сертификат",days:"Осталось дней",unknown:"Неизвестно",logout:"Выйти",enf:"Принудительно",obs:"Только наблюдение",uns:"Не поддерживается",capAuth:"Вход и сессии (enroll, роли, аудит)",capQuota:"Блокировка по квоте/сроку (~5 мин)",capTraffic:"Статистика трафика",capIp:"Лимит IP / привязка HWID",add:"Добавить",actions:"Действия",dis:"Отключить",en:"Включить",del:"Удалить",reset:"Сброс пароля",exp:"Экспорт ссылок",limit:"Квота",conf:"Подтвердить",cancel:"Отмена",preview:"Предпросмотр (было → станет)",subr:"Обновить sub-токен",subv:"Отозвать sub-токен",close:"Закрыть и очистить",done:"Готово",nameph:"имя пользователя",tagph:"тег",quotaph:"квота ГБ (0=безлимит)"},
"fa":{login:"ورود",note:"در ترمینال محلی یک توکن enroll یک‌بارمصرف بسازید و اینجا بچسبانید. ۱۰ دقیقه معتبر و فقط یک بار.",token:"توکن enroll",go:"باز کردن پنل",bad:"توکن نامعتبر یا منقضی",overview:"نمای کلی",users:"کاربران",certs:"گواهی‌ها",cap:"قابلیت‌ها",regs:"رجیستری‌ها",ucount:"کاربران",soft:"سهمیه و انقضا اجرای نرم است: نگهبان حدود ۵ دقیقه پس از عبور مسدود می‌کند، قطع فوری نیست.",name:"کاربر",core:"هسته/برچسب",quota:"سهمیه GB",used:"مصرف GB",expire:"انقضا",state:"وضعیت",on:"فعال",disabled:"غیرفعال",blocked:"مسدود",never:"نامحدود",path:"گواهی",days:"روز باقی‌مانده",unknown:"نامشخص",logout:"خروج",enf:"اجباری",obs:"فقط مشاهده",uns:"پشتیبانی نمی‌شود",capAuth:"ورود و نشست (enroll، نقش‌ها، ممیزی)",capQuota:"مسدودسازی سهمیه/انقضا (~۵ دقیقه)",capTraffic:"آمار ترافیک",capIp:"محدودیت IP / اتصال HWID",add:"افزودن کاربر",actions:"عملیات",dis:"غیرفعال",en:"فعال",del:"حذف",reset:"بازنشانی اعتبار",exp:"خروجی پیوند",limit:"سهمیه",conf:"تأیید اجرا",cancel:"لغو",preview:"پیش‌نمایش (قدیم ← جدید)",subr:"چرخش توکن اشتراک",subv:"لغو توکن اشتراک",close:"بستن و پاک‌کردن",done:"انجام شد",nameph:"نام کاربر جدید",tagph:"برچسب",quotaph:"سهمیه GB (۰=نامحدود)"}
};
let role = "viewer";
let pending = null;
let lang = new URLSearchParams(location.search).get("lang") || "zh";
if (!T[lang]) lang = "zh";
const $ = id => document.getElementById(id);
function t(k){ return T[lang][k] || T.zh[k] || k; }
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
  rows.forEach(r => { const row = el("tr");
    r.forEach(c => { const td = el("td");
      if (c && c.tag) { const s = el("span", c.text, "tag " + c.cls); td.appendChild(s); }
      else if (c && c.btns) { td.className = "act";
        c.btns.forEach(b => { const btn = el("button", b[0]);
          btn.addEventListener("click", b[1]); td.appendChild(btn); }); }
      else td.textContent = c == null ? "" : String(c);
      row.appendChild(td); });
    tb.appendChild(row); });
  return tb;
}
async function load(){
  let status;
  try { status = await api("/api/status"); }
  catch(e){ $("login").hidden = false; $("panel").hidden = true; $("logout").hidden = true; return; }
  $("login").hidden = true; $("panel").hidden = false; $("logout").hidden = false;
  role = status.role || "viewer";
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
      : {tag:1,text:t("on"),cls:"blue"};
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
  const cap = $("cap"); cap.textContent = "";
  cap.appendChild(table(["", ""], [
    [t("capAuth"), {tag:1,text:t("enf"),cls:"blue"}],
    [t("capQuota"), {tag:1,text:t("obs"),cls:"yellow"}],
    [t("capTraffic"), {tag:1,text:t("obs"),cls:"yellow"}],
    [t("capIp"), {tag:1,text:t("uns"),cls:"red"}]
  ]));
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
      if (l.qr_svg) { const img = el("img", null, "qr");
        img.alt = "QR";
        img.src = "data:image/svg+xml;utf8," + encodeURIComponent(l.qr_svg);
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
         " → " + (u.disabled ? t("on") : t("disabled")), t("soft")])],
    [t("exp"), async () => {
      try { showExport(await writeOp("user.export", base)); }
      catch(e){ $("msg").textContent = e.message; }
    }]
  ];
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
applyText();
load();
