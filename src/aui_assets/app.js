"use strict";
const K=["login","note","token","go","bad","overview","users","certs","cap","regs","ucount","soft","name","core","quota","used","expire","state","on","disabled","blocked","never","path","days","unknown","logout","enf","obs","uns","capAuth","capQuota","capTraffic","capIp","add","actions","dis","en","del","reset","exp","limit","conf","cancel","preview","subr","subv","close","done","nameph","tagph","quotaph","stats","up","down","period","online","kick","kickwarn","statnote","capNote","theme","auto","dark","light","tokens","alerts","scope","days","lastused","revoked","tgset","test","check","configured","notconf","selfcheck","runcheck","inbounds","port","transport","security","edit"];
const T={"zh":["登录","输入登录凭证。","登录凭证","进入","令牌无效","总览","用户","证书","能力","注册","用户","软强制：约 5 分钟内封禁。","用户","核心","配额","已用","到期","状态","正常","已停用","已封禁","不限","证书","天数","未知","退出","已强制","仅观测","不支持","登录","封禁 ~5min","流量","IP / HWID","新增","操作","停用","启用","删除","重置","导出","改配额","确认","取消","变更预览","轮换令牌","撤销令牌","关闭","完成","用户名","标签 tag","配额（0=不限）","统计","上行","下行","周期","在线","踢下线","警告：kick 只断一条、可重连。","5 分钟刷新。IP 仅观测；HWID 不支持。","能力","主题","跟随系统","深色","浅色","API 令牌","告警","权限","天数","最近使用","已撤销","Telegram 设置","测试","检查","已配置","未配置","连通性自检","运行自检","入站","端口","传输","安全","修改"],
"zh-tw":["登入","輸入登入憑證。","登录凭证","進入","令牌無效","總覽","用戶","憑證","能力","註冊","用戶","軟強制：約 5 分鐘內封禁。","用戶","核心","配額","已用","到期","狀態","正常","已停用","已封禁","不限","憑證","天數","未知","退出","已強制","僅觀測","不支援","登入","封禁 ~5min","流量","IP / HWID","新增","操作","停用","啟用","刪除","重置","匯出","改配額","確認","取消","變更預覽","輪換令牌","撤銷令牌","關閉","完成","用戶名","標籤 tag","配額（0=不限）","統計","上行","下行","週期","在線","踢下線","警告：kick 只斷一條、可重連。","5 分鐘刷新。IP 僅觀測；HWID 不支援。","能力","主题","跟随系统","深色","浅色","API 令牌","告警","權限","天數","最近使用","已撤銷","Telegram 設定","測試","檢查","已配置","未配置","連通性自檢","運行自檢","入站","埠","傳輸","安全","修改"],
"en":["Sign in","Enter your login credential.","credential","Open","Invalid token","Home","Users","Certs","Capability","Regs","Users","Soft: blocked within ~5 min.","User","Core","Quota","Used","Expires","State","Active","Disabled","Blocked","Unlimited","Certificate","Days","Unknown","Sign out","Enforced","Observed only","Unsupported","Login","Block ~5min","Traffic","IP / HWID","Add","Actions","Disable","Enable","Delete","Reset","Export","Set quota","OK","Cancel","Preview","Rotate token","Revoke token","Close","Done","user name","tag","quota (0=∞)","Stats","Up","Down","Period","Online","Kick","Warning: kick drops one connection, may reconnect.","5-min refresh. IPs observed; HWID unsupported.","Capability","主題","跟隨系統","深色","淺色","API tokens","Alerts","Scope","Days","Last used","Revoked","Telegram","Test","Check","Configured","Not configured","Connectivity","Run check","Inbounds","Port","Transport","Security","Edit"],
"ja":["ログイン","ログイン認証情報を入力。","認証情報","開く","トークン無効","概要","ユーザー","証明書","機能","登録","ユーザー","ソフト強制：約5分で遮断。","ユーザー","コア","クォータ","使用","期限","状態","有効","無効化","遮断中","無制限","証明書","日数","不明","ログアウト","強制","観測のみ","未対応","ログイン","遮断 ~5分","トラフィック","IP / HWID","追加","操作","無効化","有効化","削除","リセット","出力","クォータ変更","確認","取消","変更プレビュー","トークン更新","トークン失効","閉じる","完了","ユーザー名","タグ","クォータ（0=∞）","統計","上り","下り","期間","オンライン","キック","警告：kick は1接続のみ・再接続可。","5分更新。IP 観測のみ；HWID 未対応。","能力","Theme","Auto","Dark","Light","APIトークン","アラート","権限","日数","最終使用","失効済","Telegram","テスト","確認","設定済","未設定","接続チェック","実行","インバウンド","ポート","転送","セキュリティ","編集"],
"ru":["Вход","Введите учётные данные.","данные","Открыть","Недействительный токен","Обзор","Пользователи","Сертификаты","Возможности","Реестры","Пользователи","Мягко: блок в течение ~5 мин.","Пользователь","Ядро","Квота","Использовано","Истекает","Состояние","Активен","Отключён","Заблокирован","Безлимит","Сертификат","Дней","Неизвестно","Выйти","Принудительно","Только наблюдение","Не поддерживается","Вход","Блок ~5 мин","Трафик","IP / HWID","Добавить","Действия","Отключить","Включить","Удалить","Сброс","Экспорт","Квота","OK","Отмена","Предпросмотр","Обновить токен","Отозвать токен","Закрыть","Готово","имя","тег","квота (0=∞)","Статистика","Вверх","Вниз","Период","Онлайн","Кик","Внимание: kick — одно соединение.","Обновление 5 мин. IP наблюдение; HWID нет.","Возможности","テーマ","自動","ダーク","ライト","API токены","Оповещения","Доступ","Дней","Использован","Отозван","Telegram","Тест","Проверка","Настроено","Не настроено","Проверка связи","Запуск","Входящие","Порт","Транспорт","Безопасность","Изменить"],
"fa":["ورود","اطلاعات ورود را وارد کنید.","اطلاعات ورود","باز کردن","توکن نامعتبر","نمای کلی","کاربران","گواهی","قابلیت","رجیستری","کاربران","اجرای نرم: مسدودی حدود ۵ دقیقه.","کاربر","هسته","سهمیه","مصرف","انقضا","وضعیت","فعال","غیرفعال","مسدود","نامحدود","گواهی","روز","نامشخص","خروج","اجباری","فقط مشاهده","پشتیبانی نمی‌شود","ورود","مسدودی ~۵ دقیقه","ترافیک","IP / HWID","افزودن","عملیات","غیرفعال","فعال","حذف","بازنشانی","خروجی","سهمیه","تأیید","لغو","پیش‌نمایش","چرخش توکن","لغو توکن","بستن","انجام شد","نام کاربر","برچسب","سهمیه (۰=∞)","آمار","آپلود","دانلود","دوره","آنلاین","قطع اتصال","هشدار: kick یک اتصال.","تازه‌سازی ۵ دقیقه. IP مشاهده؛ HWID نه.","قابلیت","تم","خودکار","تیره","روشن","توکن API","هشدار","دسترسی","روز","آخرین استفاده","لغوشده","تلگرام","آزمایش","بررسی","تنظیم‌شده","تنظیم‌نشده","بررسی اتصال","اجرا","ورودی","پورت","انتقال","امنیت","ویرایش"]};
const B = location.pathname.replace(/\/$/, "");
let role = "viewer";
let pd = null;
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
function at(){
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
  const navKeys = ["overview","users","stats","certs","cap","tokens","alerts"];
  document.querySelectorAll("#nav button").forEach((b,i) => b.textContent = t(navKeys[i]));
  $("h-cap").textContent = t("cap");$("h-tokens").textContent=t("tokens");$("h-alerts").textContent=t("alerts");$("token-add").textContent=t("add");$("alert-save").textContent=t("tgset");$("alert-test").textContent=t("test");$("alert-check").textContent=t("check");$("h-inbounds").textContent=t("inbounds");$("ib-add").textContent=t("add");$("h-selfcheck").textContent=t("selfcheck");$("selfcheck-run").textContent=t("runcheck");
  $("soft-note").textContent = t("soft");
  $("logout").textContent = t("logout");
  const th = $("theme");
  th.options[0].textContent = t("auto"); th.options[1].textContent = t("dark");
  th.options[2].textContent = t("light"); th.title = t("theme");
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
  if (!rows.length){ const row=el("tr"); const td=el("td","—","mu2"); td.colSpan=head.length; row.appendChild(td); tb.appendChild(row); }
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
  let status;
  try { status = await api(B + "/api/status"); }
  catch(e){ $("login").hidden = false; $("panel").hidden = true; $("logout").hidden = true; return; }
  $("login").hidden = true; $("panel").hidden = false; $("logout").hidden = false;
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
  const users = (await api(B + "/api/users")).users || [];
  const urows = users.map(u => {
    const used = ((u.used_up||0) + (u.used_down||0)) / 1073741824;
    const state = u.blocked ? {tag:1,text:t("blocked")+" ("+u.blocked+")",cls:"red"}
      : u.disabled ? {tag:1,text:t("disabled"),cls:"yellow"}
      : {tag:1,text:t("on"),cls:"green"};
    const row = [u.name, (u.core||"") + " / " + (u.tag||""),
      u.quota_gb ? String(u.quota_gb) : t("never"), used.toFixed(2),
      u.expire_at ? new Date(u.expire_at*1000).toLocaleDateString() : t("never"), state];
    if (role !== "viewer") row.push({btns: ub(u)});
    return row;
  });
  const u = $("users"); u.textContent = "";
  const head = [t("name"),t("core"),t("quota"),t("used"),t("expire"),t("state")];
  if (role !== "viewer") head.push(t("actions"));
  u.appendChild(table(head, urows));
  const certs = (await api(B + "/api/certs")).certs || [];
  const crows = certs.map(c => [c.path,
    c.days_remaining == null ? t("unknown")
      : {tag:1, text:String(c.days_remaining),
         cls: c.days_remaining < 7 ? "red" : c.days_remaining < 30 ? "yellow" : "blue"}]);
  const c = $("certs"); c.textContent = "";
  c.appendChild(table([t("path"), t("days")], crows));
  const stats = await api(B + "/api/stats").catch(() => ({users:[]}));
  const gb = n => ((n||0)/1073741824).toFixed(2);
  const lab = v => v === "e" ? {tag:1,text:t("enf"),cls:"green"}
    : v === "o" ? {tag:1,text:t("obs"),cls:"yellow"}
    : {tag:1,text:t("uns"),cls:"red"};
  const srows = (stats.users || []).map(u => {
    const c = u.capability || "";
    const pct = u.quota_gb ? ((u.used_up||0)+(u.used_down||0))*100/(u.quota_gb*1073741824) : null;
    const row = [u.name, (u.core||"") + " / " + (u.tag||""),
      c[0] === "u" ? t("uns") : gb(u.used_up),
      c[0] === "u" ? t("uns") : gb(u.used_down),
      u.quota_gb ? String(u.quota_gb) : t("never"),
      pct == null ? "" : {bar:pct},
      u.period || "",
      u.online == null ? (c[2] === "u" ? t("uns") : t("unknown")) : String(u.online) +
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
  (stats.users || []).forEach(u => { if (!seen[u.core]) seen[u.core] = u.capability || ""; });
  const caprows = [[t("capAuth"), {tag:1,text:t("enf"),cls:"green"}]];
  Object.keys(seen).forEach(core => {
    const c = seen[core];
    [["capTraffic",c[0]],["capQuota",c[1]],["online",c[2]],["kick",c[3]],"ورودی","پورت","انتقال","امنیت","ویرایش"]
      .forEach(x => caprows.push([core + " · " + t(x[0]), lab(x[1])]));
  });
  caprows.push([t("capIp"), {tag:1,text:t("obs") + " / " + t("uns"),cls:"yellow"}]);
  cap.appendChild(table([t("capNote"), ""], caprows));
  const tk=await api(B+"/api/tokens").catch(()=>({tokens:[]}));
  const tr=(tk.tokens||[]).map(x=>[x.name,x.scope,x.expires?new Date(x.expires*1000).toLocaleDateString():t("never"),x.last_used?new Date(x.last_used*1000).toLocaleString():"",x.revoked?{tag:1,text:t("revoked"),cls:"red"}:{tag:1,text:t("on"),cls:"green"},{btns:role==="owner"?[[t("subr"),()=>preview("api_token.rotate",{id:x.id,confirm:true},[x.name+": "+t("subr")])],[t("subv"),()=>preview("api_token.revoke",{id:x.id,confirm:true},[x.name+": "+t("subv")])]]:[]}]);
  const tn=$("tokens");tn.textContent="";tn.appendChild(table([t("name"),t("scope"),t("expire"),t("lastused"),t("state"),t("actions")],tr));
  const al=await api(B+"/api/alert").catch(()=>({}));
  $("alert-state").textContent=al.telegram_configured?t("configured"):t("notconf");
  const ib=await api(B+"/api/inbounds").catch(()=>({inbounds:[]}));
  const ibr=(ib.inbounds||[]).map(x=>[x.core,x.tag,x.protocol,String(x.port),x.transport,x.security,{btns:role==="owner"?[[t("edit"),()=>{const a={core:x.core,tag:x.tag,protocol:$("ib-proto").value,port:Number($("ib-port").value||x.port),transport:$("ib-trans").value,security:$("ib-sec").value,confirm:true};preview("inbound.update",a,[x.core+"/"+x.tag+" "+x.port+" -> "+a.port+" "+a.protocol+"/"+a.transport+"/"+a.security]);}],[t("del"),()=>preview("inbound.delete",{core:x.core,tag:x.tag,confirm:true},[x.core+"/"+x.tag+" "+t("del")])]]:[]}]);
  const ibn=$("inbounds");ibn.textContent="";ibn.appendChild(table([t("core"),"tag",t("capNote"),t("port"),t("transport"),t("security"),t("actions")],ibr));
}
$("login-btn").addEventListener("click", async () => {
  $("login-err").textContent = "";
  try {
    await api(B + "/api/login", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify({token: $("token").value.trim()})});
    $("token").value = "";
    load();
  } catch(e){ $("login-err").textContent = t("bad"); }
});
$("logout").addEventListener("click", async () => {
  try { await api(B + "/api/logout", {method:"POST",
    headers:{"Content-Type":"application/json"}, body:"{}"}); } catch(e){}
  load();
});
$("lang").addEventListener("change", () => {
  lang = $("lang").value; at(); load();
});

function idem(){ return (crypto.randomUUID ? crypto.randomUUID()
  : Date.now() + "-" + Math.random().toString(16).slice(2)); }
function preview(op, args, lines){
  pd = {op: op, args: args, idem: idem()};
  const d = $("diff"); d.textContent = "";
  lines.forEach(l => d.appendChild(el("p", l)));
  $("confirmbox").hidden = false;
  $("confirmbox").scrollIntoView();
}
async function writeOp(op, args, key){
  const r = await fetch(B + "/api/op", {method:"POST",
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
function ub(u){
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
  pd = null; $("confirmbox").hidden = true;
});
$("confirm-btn").addEventListener("click", async () => {
  if (!pd) return;
  const job = pd; pd = null; $("confirmbox").hidden = true;
  try {
    const v = await writeOp(job.op, job.args, job.idem);
    $("msg").textContent = t("done") + ": " + ((v.notes || []).join("; "));
    if (v.extra && v.extra.sub_token) showExport({links:[], extra:v.extra});if(v.token)showExport({links:[],extra:{sub_token:v.token}});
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
at();
load();
setInterval(() => { if (!$("panel").hidden) load(); }, 300000);

const ca = () => {
  const a = [...document.querySelectorAll("#nav button")].map(b =>
    [b.textContent, () => b.click()]);
  a.push([t("logout"), () => $("logout").click()]);
  return a;
};
function cs(){
  const box = $("cmd"), list = $("cmd-list"), q = $("cmd-q");
  box.hidden = false; q.value = ""; list.textContent = "";
  ca().forEach(x => { const b = el("button", x[0]);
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
});
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k"){
    e.preventDefault(); $("cmd").hidden ? cs() : $("cmd").hidden = true; }
  if (e.key === "Escape") $("cmd").hidden = true;
});

function theme(v){
  localStorage.setItem("aui-theme", v);
  const dark = v === "dark" || (v === "auto" &&
    matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
$("theme").value = new URLSearchParams(location.search).get("theme") || localStorage.getItem("aui-theme") || "auto";
theme($("theme").value);
$("theme").addEventListener("change", () => theme($("theme").value));
matchMedia("(prefers-color-scheme: dark)").addEventListener("change",
  () => theme($("theme").value));

$("token-add").addEventListener("click",()=>preview("api_token.create",{name:$("tk-name").value.trim(),scope:$("tk-scope").value,days:Number($("tk-days").value||90)},[t("tokens")+": "+$("tk-name").value.trim()]));
$("alert-save").addEventListener("click",()=>{preview("alert.set",{telegram_token:$("al-token").value.trim(),chat_id:$("al-chat").value.trim(),confirm:true},[t("tgset")]);$("al-token").value="";});
const alop=async op=>{try{const v=await writeOp(op,{});$("msg").textContent=(v.notes||[]).join("; ");}catch(e){$("msg").textContent=e.message;}};
$("alert-test").addEventListener("click",()=>alop("alert.test"));
$("alert-check").addEventListener("click",()=>alop("alert.check"));

$("selfcheck-run").addEventListener("click",async()=>{try{const d=await writeOp("selfcheck.run",{});const box=$("selfcheck");box.textContent="";(d.stages||[]).forEach(st=>{box.appendChild(el("p",st.stage+": "+(st.ok?"OK":"FAIL")+(st.ms!=null?" "+st.ms+"ms":"")+(st.cert_days!=null?" cert "+st.cert_days+"d":"")));});}catch(e){$("msg").textContent=e.message;}});

$("ib-add").addEventListener("click",()=>{const a={core:$("ib-core").value,tag:$("ib-tag").value.trim(),protocol:$("ib-proto").value,port:Number($("ib-port").value),transport:$("ib-trans").value,security:$("ib-sec").value,confirm:true};preview("inbound.create",a,[a.core+"/"+a.tag+" "+a.port+" "+a.protocol+"/"+a.transport+"/"+a.security]);});
