"use strict";
(() => {
  // The fragment is exchanged once. Neither the token nor credentials belong
  // in history, logs, local storage, chart labels or subsequent requests.
  let token = location.hash.slice(1);
  if (token || location.search) history.replaceState(null, "", "/");
  const https = location.protocol === "https:";
  const $ = id => document.getElementById(id);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  };
  const shapes = {
    grid:"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    gear:"M4 5h16v14H4zM8 9l3 3-3 3m6 0h3",
    links:"M16 20v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M13 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0M17 4q6 3 0 6M18 14q4 1 4 6",
    gauge:"M3 19a10 10 0 1 1 18 0ZM12 14l5-6M11 14a1 1 0 1 0 2 0 1 1 0 1 0-2 0",
    server:"M3 4h18v6H3zM3 14h18v6H3zM6 7h1m-1 10h1",
    tune:"M3 7h6m4 0h8M3 17h10m4 0h4M9 5h4v4H9zM13 15h4v4h-4z",
    pulse:"M2 12h5l3-9 4 18 3-9h5",
    lock:"M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 15v2",
    arrow:"M4 12h16m-6-6 6 6-6 6",
    eye:"M2 12Q12 -3 22 12Q12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
    conceal:"M3 3l18 18M9 5Q16 3 22 12l-3 4M5 8l-3 4q6 9 14 6M10 10a3 3 0 0 0 4 4",
    exit:"M9 4H4v16h5m8-13 5 5-5 5m5-5H9",
    sun:"M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
    moon:"M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z",
    check:"M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M7 12l3.5 3.5 6.5-7",
    alert:"M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 7v6m0 4h.01",
    plus:"M12 5v14M5 12h14",x:"M6 6l12 12M6 18 18 6",
    search:"M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6",
    up:"M6 15l6-6 6 6",down:"M6 9l6 6 6-6",right:"M9 6l6 6-6 6",
    copy:"M8 8h12v13H8zM4 16V4h12"
  };
  function icon(name, cls = "") {
    const ns = document.querySelector(".brand svg").namespaceURI;
    const svg = document.createElementNS(ns,"svg");
    const path = document.createElementNS(ns,"path");
    for (const [k,v] of Object.entries({viewBox:"0 0 24 24", fill:"none", stroke:"currentColor",
      "stroke-width":1.8, "stroke-linecap":"round", "stroke-linejoin":"round", "aria-hidden":true, class:cls}))
      svg.setAttribute(k,v);
    path.setAttribute("d",shapes[name]);
    svg.append(path);
    return svg;
  }
  document.querySelectorAll("[data-icon]").forEach(n => n.append(icon(n.dataset.icon)));
  const num = n => Number.isFinite(n) ? n.toLocaleString("ru-RU",{maximumFractionDigits:1}) : "—";
  const speed = n => n>0 && n<.05 ? "<0,1" : num(n);
  const size = pair => {
    if (!Array.isArray(pair)) return "—";
    let n=pair[0]+pair[1], unit=0;
    while(n>=1e3 && unit<4){ n/=1e3; unit++; }
    return num(n)+" "+["Б","КБ","МБ","ГБ","ТБ"][unit];
  };
  const clock = t => t ? new Date(t).toLocaleTimeString("ru-RU",{hour:"2-digit",minute:"2-digit"}) : "—";
  function ago(t) {
    if (!t) return "Нет данных";
    const m=Math.max(0,Math.floor((Date.now()-t)/60000));
    if (m<1) return "Был только что";
    return "Был "+(m<60 ? m+" мин" : m<1440 ? Math.floor(m/60)+" ч" : Math.floor(m/1440)+" дн")+" назад";
  }
  const short = {ordered:"По порядку",smart:"Автовыбор","round-robin":"По очереди"};
  let revision, state={}, csrf=sessionStorage.getItem("mtevil-csrf")||"", range=60, sort="rate", asc=false, page=0, focusPoint=null;
  let points=[], pending=false, loading=null, stopped=true, operation=0, toast;
  let passwordMode=false, account=null;
  const operatorActions=["doctor","weight","flow","strategy","pause","resume"];
  const can=name=>!account || account.role==="admin" ||
    (account.role==="operator" && operatorActions.includes(name));
  function setAccount(next){
    if(account && next && account.role!==next.role){
      if(dialog.open)dialog.close();
      clean();
      window.mtevilAccountClose?.();
    }
    account=next||null;
    const roles={admin:"Администратор",operator:"Оператор",viewer:"Наблюдатель"};
    $("account").hidden=!account;
    $("account-login").textContent=$("account").title=account?.login||"";
    $("account-role").textContent=account && Object.hasOwn(roles,account.role)?roles[account.role]:"";
    document.querySelectorAll('[data-action="doctor"],[data-action="add"]').forEach(b=>b.hidden=!can(b.dataset.action));
  }
  const dialog=$("modal"), detail=$("detail");
  let onSnapshot=null, opener=null;
  function theme(value) {
    document.documentElement.dataset.theme = value;
    $("theme").replaceChildren(icon(value==="dark"?"sun":"moon"));
    $("theme").ariaLabel=value==="dark"?"Светлая тема":"Тёмная тема";
  }
  theme(localStorage.getItem("mtevil-theme")==="light"?"light":"dark");
  function health(title, text, tone="warn") {
    // Replacing an unchanged live region can announce it on every poll.
    const heading=$("health"), advice=$("advice");
    if(heading.textContent!==title || !heading.firstElementChild?.classList.contains(tone))
      heading.replaceChildren(icon(tone==="good"?"check":"alert",tone),title);
    // A role change can affect the suggested action without changing the status.
    if(advice.textContent!==text) advice.textContent=text;
  }
  function routeStatus(n,edge){
    if(n.paused)return "paused";
    if(n.stale || !n.checked_unix_ms)return "unknown";
    if(!edge)return n.reachable===true?"good":n.reachable===false?"failed":"unknown";
    if(n.breaker==="half_open")return "testing";
    if(n.breaker==="open" || n.probe_result==="transport_failure")return "failed";
    // A negative ACK confirms the node responded. Only its probed DC failed.
    if(n.probe_result==="negative_ack")return "partial";
    return n.breaker==="closed" && n.probe_result==="positive_ack"?"good":"unknown";
  }
  function status(s,routes) {
    const diagnose=can("doctor")?"Нажмите «Проверить» для диагностики.":"Обратитесь к администратору.";
    if (s.unavailable) return health("Нет связи с сервером",https
      ? "Проверьте доступ панели к Docker. Повторим запрос автоматически."
      : "Проверьте туннель SSH и доступ к Docker. Повторим запрос автоматически.","bad");
    if (s.running===false) return health("Прокси остановлен",can("doctor")?
      "Запустите контейнер на сервере и нажмите «Проверить».":"Попросите администратора запустить контейнер на сервере.","bad");
    if (s.stale) return health("Данные устарели","Проверьте свободное место и журнал прокси. Последние данные сохранены на экране.");
    const enabled=routes.filter(r=>r!=="paused");
    if(routes.length && !enabled.length)return health("Все выходы на паузе",
      can("resume")?"Возобновите работу хотя бы одного выхода.":diagnose,"bad");
    if(enabled.length && enabled.every(r=>r==="failed"))
      return health(s.role==="edge"?"Выходы недоступны":"Нет связи с Telegram",diagnose,"bad");
    if (s.users_supported===false && s.role!=="egress")
      return health("Нужна новая версия прокси","Данные о пользователях недоступны. На сервере выполните mtevilctl update.");
    if (s.access_reload_failed || s.policy_reload_failed || s.policy_synced===false)
      return health("Изменения не применены","Проверьте "+(s.access_reload_failed?"файл пользователей":"настройки трафика")+". Прокси использует прежние значения.");
    if (s.history_save_failed || s.history_load_failed) return health("Проблема с историей","Проверьте место на диске и права на файл статистики.");
    if (s.clock_jump) return health("Часы сервера изменились","Проверьте синхронизацию времени. При расхождении больше ±30 с новые подключения могут не пройти.");
    if (s.disk_low) return health("Заканчивается место на диске","Освободите место на диске, где хранятся данные прокси.");
    if (s.certificate_unavailable) return health("Сертификат не проверен","Проверьте доступность сайта и срок действия сертификата HTTPS.");
    if (s.certificate_expiring) return health("Истекает сертификат HTTPS","До истечения меньше 14 дней. Проверьте автоматическое продление или обновите сертификат.");
    const {me}=s;
    if (me?.degraded) return health("Проблема со связью Telegram",diagnose);
    if(enabled.some(r=>r==="failed" || r==="partial"))return health("Часть маршрутов недоступна",diagnose);
    if(!enabled.length || enabled.some(r=>r!=="good"))
      return health("Прокси запущен","Не все маршруты проверены. "+diagnose);
    health(s.role==="edge"?"Выходы доступны":"Есть связь с Telegram","","good");
  }
  function measure(id, amount, unit) {
    $(id).replaceChildren(el("strong","",amount),el("span","",unit));
  }
  function button(text, fn, cls="bordered") {
    const b=el("button",cls,text);
    b.type="button"; b.onclick=fn;
    return b;
  }
  function render(s) {
    state=s;
    const edge=s.role==="edge", stale=s.stale||s.unavailable||!s.running;
    const rows=edge?s.egress_nodes||[]:s.telegram_dc||[];
    const routes=rows.map(n=>routeStatus(n,edge));
    status(s,routes);
    $("dash").hidden=false;
    $("mode").textContent=edge?"Через выходы":s.role==="direct"?"Прямое соединение":s.role==="egress"?"Сервер выхода":"";
    $("fresh").textContent=s.ts_unix_ms?(stale?"Замер в ":"Обновлено в ")+clock(s.ts_unix_ms):"Нет замеров";
    $("version").textContent="mtevil"+(s.version?" "+s.version:"");
    const active=stale?null:s.active_sessions;
    measure("active",num(active),active==null?"нет данных":active%10===1 && active%100!==11?"активное":"активных");
    measure("speed",speed(stale?null:s.to_clients_mbps),(s.flow_mbps>0?"из "+num(s.flow_mbps)+" ":"")+"Мбит/с");
    const reachable=routes.filter(r=>r==="good" || r==="partial").length;
    $("scope").textContent=edge?"Выходы":"Центры Telegram";
    const known=!stale && (reachable>0 || routes.includes("failed"));
    measure("counts",known?reachable:"—",known?"из "+rows.length+" на связи":"нет замеров");
    $("nodes-title").textContent=edge?"Выходы":"Доступность Telegram";
    $("strategy").hidden=!edge||!can("strategy");
    $("strategy").replaceChildren(short[s.strategy]||"Стратегия",icon("down"));
    if(s.role==="egress" && ($("people").contains(document.activeElement) || document.activeElement===$("people-link")))
      $("main").focus();
    $("people-link").hidden=$("people").hidden=s.role==="egress";
    for(const btn of document.querySelectorAll('[data-action="strategy"],[data-action="flow"],[data-action="add"]'))
      btn.disabled=stale||!s.revision;
    $("query").disabled=stale && !(s.users||[]).length;
    document.querySelector('[data-action="flow"]').hidden=s.role==="egress"||!can("flow");
    const nodes=$("nodes"), previous=document.activeElement?.dataset.node;
    const preferred=routes.indexOf("good"), partial=routes.includes("partial");
    nodes.replaceChildren();
    for (const [i,n] of rows.entries()) {
      const title=edge?n.name:"Центр "+Math.abs(n.dc)+(n.dc<0?" · медиа":"");
      const ok=!stale && routes[i]==="good";
      let role;
      if(n.paused)role="Пауза";
      else if(stale || routes[i]==="unknown")role=(n.stale||stale)&&n.checked_unix_ms?"Последний замер":"Нет замера";
      else if(routes[i]==="testing")role="Проверяем";
      else if(routes[i]==="partial")role=n.probe_dc?
        "Нет связи с DC "+Math.abs(n.probe_dc)+(n.probe_dc<0?" · медиа":""):"Сбой маршрута";
      else if(!ok)role="Нет связи";
      else if(!edge || partial)role="Доступен";
      else role=s.strategy==="ordered"&&i!==preferred?"Резерв":"Активный";
      const ms=ok?(edge?n.ack_ms??n.probe_ms:n.rtt_ms):null;
      const editable=edge&&can(n.paused?"resume":"pause");
      const row=editable?button("",()=>nodeMenu(n,role),"node"):el("div","node");
      const mark=el("span","symbol "+(ok?"good":n.paused?"":"warn"));
      const live=ok && edge && !partial && (s.strategy!=="ordered" || i===preferred);
      if(live) mark.classList.add("selected-route");
      mark.append(icon("server"));
      const track=el("span","track");
      track.append(mark);
      const label=el("span","truncate",title);
      label.title=title;
      label.append(el("span",live?"secondary selected-route":"secondary",role+(n.checked_unix_ms?" · "+clock(n.checked_unix_ms):"")));
      const latency=el("span","tail",ms==null?"—":num(ms));
      if(ms!=null) latency.append(el("span","unit"," мс"));
      row.append(track,label,latency);
      if(editable){row.disabled=stale||!s.revision;row.append(icon("right"));row.dataset.node=n.node;}
      nodes.append(row);
    }
    if(!rows.length) nodes.append(el("p","empty",edge?"Выходы ещё не настроены.":"Ждём первую проверку Telegram."));
    nodes.tabIndex=nodes.scrollHeight>nodes.clientHeight?0:-1;
    if(previous) nodes.querySelector('[data-node="'+previous+'"]')?.focus({preventScroll:true});
    renderUsers(); plot();
    if(dialog.open)onSnapshot?.();
  }
  const pageBack=button("Назад",()=>renderUsers(-1)), pageNext=button("Далее",()=>renderUsers(1));
  const pageNumber=document.createTextNode("");
  function renderUsers(step=0) {
    const list=state.users||[], term=$("query").value.toLowerCase();
    const stale=state.stale||!state.running||state.unavailable;
    const value=(u,k)=>k==="rate"?u.rate_mbps:k==="day"?u.bytes_24h?.reduce((a,b)=>a+b):k==="month"?u.bytes_30d?.reduce((a,b)=>a+b):u[k];
    const rows=list.filter(u=>u.name.toLowerCase().includes(term)).sort((a,b)=>{
      const x=value(a,sort), y=value(b,sort);
      if(x==null && y!=null) return 1;
      if(y==null && x!=null) return -1;
      const order=sort==="name"?a.name.localeCompare(b.name):(x??0)-(y??0);
      return (asc?order:-order) || (b.active||0)-(a.active||0) || a.name.localeCompare(b.name);
    });
    const target=$("users"), active=document.activeElement, key=active?.dataset.user;
    const count=20;
    const pages=Math.ceil(rows.length/count);
    page=Math.max(0,Math.min(page+step,pages-1));
    $("total").textContent=(stale||state.users_supported===false)&&!list.length?"":list.length;
    target.replaceChildren();
    $("labels").hidden=!list.length;
    for(const b of document.querySelectorAll("[data-sort]")) {
      b.setAttribute("aria-pressed",b.dataset.sort===sort);
      b.querySelector("svg")?.remove();
      if (b.dataset.sort===sort) b.append(icon(asc?"up":"down"));
    }
    for (const u of rows.slice(count*page,count*(page+1))) {
      const row=button("",()=>userMenu(u),"row");
      row.dataset.user=u.name+"/"+u.primary;
      const who=el("span","who"), name=el("span","truncate",u.name);
      name.title=u.name;
      const online=!stale && u.active>0;
      name.append(el("span","secondary"+(online?" good":""),u.primary?"Основной ключ":online?"Подключён":stale?"Нет замера":ago(u.last_seen_unix_ms)));
      who.append(el("span","initial",u.name[0].toUpperCase()),name);
      row.append(who);
      for(const [label,v] of [["Соединений",num(stale?null:u.active)],["Мбит/с",speed(stale?null:u.rate_mbps)],["За 24 ч",size(u.bytes_24h)],["За 30 дней",size(u.bytes_30d)]]) {
        const cell=el("span","number");
        cell.append(el("span","mini",label),v);
        row.append(cell);
      }
      row.append(el("span","weight",u.weight?"×"+u.weight:"—"),icon("right"));
      target.append(row);
      if(key===row.dataset.user) row.focus({preventScroll:true});
    }
    if(!rows.length) target.append(el("p","empty",term?"Пользователь не найден. Проверьте имя.":stale?"Список временно недоступен.":state.users_supported===false?"Для списка пользователей обновите прокси.":can("add")?"Добавьте пользователя, чтобы выдать персональную ссылку.":"Пользователей пока нет."));
    // Keep focused buttons mounted across background updates.
    const pager=$("pager");
    if(pages>1) {
      if(!pager.firstChild) pager.append(pageBack,pageNumber,pageNext);
      pageBack.disabled=!page;pageNext.disabled=page+1>=pages;
      const label=(page+1)+" из "+pages;
      if(pageNumber.data!==label) pageNumber.data=label;
    } else pager.replaceChildren();
    if(step) {
      $("people").scrollIntoView();
      target.querySelector(".row")?.focus({preventScroll:true});
    } else if(active===pageBack || active===pageNext) {
      if(pages<=1) {
        const fallback=$("query").disabled?$("people-link"):$("query");
        (target.querySelector(".row") || fallback).focus();
      } else if(active.disabled) (active===pageBack?pageNext:pageBack).focus();
    }
  }

  const canvas=$("graph");
  function plot() {
    if($("dash").hidden) return;
    const daily=range===30, step=daily?86400000:60000;
    const tick=state.ts_unix_ms||0, end=Math.floor(tick/step)*step;
    const start=end-(range-1)*step, source=state.history?.[daily?"days":"minutes"]||[];
    points=source.filter(p=>p[0]>=start && p[0]<=end).map(([time,rx,tx])=>{
      const ms=Math.min(step,tick-time);
      return {time,down:tx*.008/ms,up:rx*.008/ms};
    }).filter(p=>Number.isFinite(p.down)&&Number.isFinite(p.up));
    const empty=!points.length;
    $("nochart").hidden=!empty;
    $("nochart").textContent=empty?"Истории пока нет. Здесь появятся замеры скорости.":"";
    canvas.hidden=empty;
    $("reading").textContent="";
    if(empty) return;
    const w=canvas.clientWidth,h=canvas.clientHeight, dpr=window.devicePixelRatio || 1;
    if(w<40||h<40) return;
    canvas.width=w*dpr; canvas.height=h*dpr;
    const ctx=canvas.getContext("2d"); ctx.scale(dpr,dpr);
    const color=k=>getComputedStyle(document.documentElement).getPropertyValue("--"+k);
    const width=w-48, height=h-36, top=12;
    const peak=Math.max(.1,...points.map(p=>Math.max(p.down,p.up)));
    const scale=10**Math.floor(Math.log10(peak));
    const ceiling=[1,1.5,2,2.5,3,4,5,6,8,10].find(n=>n*scale>=peak)*scale;
    const x=t=>4+width*(t-start)/(end-start), y=v=>top+height*(1-v/ceiling);
    ctx.font="12px Inter, sans-serif"; ctx.fillStyle=color("muted");ctx.strokeStyle=color("stroke");
    ctx.textAlign="right";ctx.textBaseline="middle";
    ctx.setLineDash([3,4]);
    for(let i=0;i<5;i++){
      const n=ceiling*i/4, py=y(n);
      ctx.beginPath();ctx.moveTo(4,py);ctx.lineTo(w-40,py);ctx.stroke();
      ctx.fillText(n.toLocaleString("ru-RU",{maximumSignificantDigits:3}),w-1,py,38);
    }
    const label=(t)=>daily?new Date(t).toLocaleDateString("ru-RU",{day:"2-digit",month:"2-digit",timeZone:"UTC"}):clock(t);
    const count=w<420?3:5;
    for(let i=0;i<count;i++){
      const t=start+Math.round(i*(range-1)/(count-1))*step;
      ctx.textAlign=i===0?"left":i===count-1?"right":"center";
      ctx.fillText(label(t),x(t),h-6);
    }
    // Paint each contiguous interval separately. Missing samples must stay
    // blank even when the interval is shorter than one pixel.
    const fill=ctx.createLinearGradient(0,top,0,y(0));
    fill.addColorStop(0,color("accent")+"52");
    fill.addColorStop(1,color("accent")+"04");
    ctx.fillStyle=fill;
    let left=0;
    for(const [i,p] of points.entries()){
      const px=x(p.time);
      if(!i || points[i-1].time+step!==p.time){
        ctx.beginPath(); left=px; ctx.moveTo(left,y(0));
      }
      ctx.lineTo(px,y(p.down));
      if(points[i+1]?.time!==p.time+step){
        ctx.lineTo(px,y(0)); ctx.closePath(); ctx.fill();
      }
    }
    for(const key of ["up","down"]){
      ctx.strokeStyle=color(key==="down"?"accent":"line");
      ctx.lineWidth=key==="down"?2:1.75;
      ctx.lineJoin="round";ctx.lineCap="round";
      ctx.setLineDash(key==="down"?[]:[6,5]);
      ctx.beginPath();
      points.forEach((p,i)=>{
        const px=x(p.time),py=y(p[key]);
        if(!i||p.time-points[i-1].time!==step) {
          ctx.moveTo(px,py);
          if(points[i+1]?.time!==p.time+step)ctx.lineTo(px+.2,py);
        } else ctx.lineTo(px,py);
      });
      ctx.stroke();
    }
    const current=points[focusPoint]||points.at(-1);
    if(focusPoint!=null){
      ctx.setLineDash([]);ctx.lineWidth=1;ctx.beginPath();
      ctx.moveTo(x(current.time),top);ctx.lineTo(x(current.time),height+top);ctx.stroke();
    }
    ctx.setLineDash([]);ctx.lineWidth=2;ctx.strokeStyle=color("panel");
    for(const key of ["up","down"]){
      ctx.fillStyle=color(key==="down"?"accent":"line");
      ctx.beginPath();ctx.arc(x(current.time),y(current[key]),4,0,Math.PI*2);
      ctx.fill();ctx.stroke();
    }
    $("reading").textContent=label(current.time)+(daily?" UTC":"")+" · К клиентам "+speed(current.down)+" · От клиентов "+speed(current.up);
  }
  canvas.addEventListener("pointermove",e=>{
    if(!points.length) return;
    const t=(e.offsetX-4)/(canvas.clientWidth-48);
    const step=range===30?86400000:60000;
    const when=(Math.floor(state.ts_unix_ms/step)+(t-1)*(range-1))*step;
    focusPoint=points.reduce((best,p,i)=>Math.abs(p.time-when)<Math.abs(points[best].time-when)?i:best,0);
    plot();
  });
  canvas.onpointerleave=canvas.onblur=()=>{focusPoint=null;plot();};
  canvas.onkeydown=e=>{
    if(!["ArrowLeft","ArrowRight","Home","End"].includes(e.key))return;
    e.preventDefault();
    focusPoint=e.key==="Home"?0:e.key==="End"?points.length-1:
      Math.max(0, Math.min(points.length-1,(focusPoint??points.length-1)+(e.key==="ArrowLeft"?-1:1)));
    plot();
  };
  new ResizeObserver(plot).observe($("plot"));
  document.fonts.ready.then(plot);
  function open(title,...body){
    clean();
    if(!dialog.open){
      revision=state.revision;
      const {user,node}=document.activeElement?.dataset||{};
      opener=user?'[data-user="'+CSS.escape(user)+'"]':node?'[data-node="'+CSS.escape(node)+'"]':null;
    }
    $("title").textContent=title;
    detail.append(...body);
    dialog.scrollTop=0;
    if(!dialog.open)dialog.showModal();
    const first=detail.querySelector(".checks")?$("title"):detail.querySelector("input:not([readonly]),select,button:not(.danger)");
    (first||dialog.querySelector("button")).focus();
  }
  function clean(){
    operation++;onSnapshot=null;
    detail.querySelectorAll("input[readonly]").forEach(n=>{n.value="";});
    detail.querySelectorAll("canvas").forEach(n=>{n.width=0;});
    detail.replaceChildren(); $("error").textContent="";
  }
  dialog.onclose=()=>{
    if(dialog.open)return;
    clean();
    // Polling replaces the row the native dialog would have returned focus to.
    if(!stopped && opener && document.activeElement===document.body)
      (document.querySelector(opener)||$("people-link")).focus({preventScroll:true});
    opener=null;
  };
  function notice(text){
    $("notice").textContent=text;
    clearTimeout(toast);
    toast=setTimeout(()=>{$("notice").textContent="";},5000);
  }
  function hint(text){return el("p","hint",text);}
  function spread(label,value,cls=""){
    const line=el("div","spread");
    line.append(el("span","muted",label),el("span",cls,value??"—"));
    return line;
  }
  function stack(...children){
    const row=el("div","stack");row.append(...children);return row;
  }
  function field(text,input){const label=el("label","",text);label.append(input);return label;}
  function input(type,value,max){
    const n=el("input");n.type=type;n.value=value??"";n.required=true;
    if(type==="number"){n.min=1;n.max=max;}
    n.autocomplete="off";
    return n;
  }
  function select(items, value){
    const n=el("select");
    for(const [key,text] of Object.entries(items)) n.add(new Option(text,key));
    if(Object.hasOwn(items,value))n.value=value;
    return n;
  }
  function form(text,controls,submit,danger=false){
    const f=el("form"), b=el("button",danger?"danger":"primary",text);
    f.append(...controls,b);
    f.onsubmit=event=>{event.preventDefault();submit();};
    return f;
  }
  function dashboard(){
    document.title="Обзор сети · mtevil";
    $("access").hidden=true;
    document.body.classList.remove("locked");
  }
  function clearView(){
    stopped=true;state={};points=[];revision=undefined;page=0;pageNumber.data="";
    window.mtevilAccountClose?.();
    if(dialog.open)dialog.close();
    clean();
    setAccount(null);
    clearTimeout(toast);
    $("query").value="";
    $("dash").hidden=true;
    for(const id of ["title","notice","health","advice","mode","fresh","version","users","nodes",
      "active","speed","counts","total","pager","reading","strategy"])$(id).replaceChildren();
    canvas.width=0;
    clearLogin();
  }
  function reloadRoot(){
    // A change from /#people to / alone would leave this same document open.
    history.replaceState(null,"","/");
    location.reload();
  }
  function expired(){
    if(passwordMode && stopped)return;
    csrf="";sessionStorage.removeItem("mtevil-csrf");
    clearView();
    if(passwordMode){
      document.body.classList.add("locked");
      reloadRoot();
      return;
    }
    health("Нужна новая ссылка","Выполните mtevilctl panel на сервере и откройте одноразовую ссылку из терминала.");
  }
  async function request(path,data){
    if(stopped || (path==="action"&&!can(data?.action)))throw Error("Действие недоступно.");
    const headers={"X-Mtevil-Request":"panel"};
    const opts={method:data?"POST":"GET",headers,cache:"no-store",redirect:"error",signal:AbortSignal.timeout(data?65000:20000)};
    if(csrf)headers["X-Mtevil-Csrf"]=csrf;
    if(data){headers["Content-Type"]="application/json";headers["X-Mtevil-Csrf"]=csrf;opts.body=JSON.stringify(data);}
    let res;
    try{res=await fetch("/api/"+path,opts);}
    catch{throw Error(https
      ? "Панель не ответила. Проверьте соединение и убедитесь, что mtevilctl panel запущена на сервере."
      : "Панель не ответила. Проверьте туннель SSH и состояние прокси.");}
    if(path==="accounts"&&res.status===403)throw Error("Проверьте пароль и права доступа.");
    if(res.status===401 || res.status===403 || (https && res.status===502)){
      expired();throw Error("Войдите заново.");
    }
    const result=await res.json();
    if(!res.ok) throw Error(result.error||"Проверьте соединение и повторите.");
    return result;
  }
  async function poll(){
    if(stopped)return;
    if(loading) return loading;
    loading=(async()=>{
      try{
        const result=await request("state");
        if(stopped)return;
        if(account && account.id!==result.account?.id){expired();return;}
        setAccount(result.account);
        if(passwordMode)dashboard();
        render(result.state);
      } catch {
        if(!stopped && document.body.classList.contains("locked"))authScreen(false);
        else if(!stopped) render({...state,unavailable:true,stale:true});
      } finally{loading=null;}
    })();
    return loading;
  }
  async function action(data,message,after){
    if(pending||!csrf||!can(data.action))return;
    pending=true;
    const id=operation;
    $("error").textContent="";
    const busy=hint(data.action==="doctor"?"Проверяем соединение и версию…":"Выполняем команду…");
    busy.role="status";detail.append(busy);
    const controls=[...detail.querySelectorAll("input,select,button")].filter(n=>!n.disabled);
    controls.forEach(n=>n.disabled=true);
    try{
      if(data.action!=="doctor" && (state.stale||state.unavailable||!state.running||!revision||revision!==state.revision))
        throw Error("Список изменился. Закройте окно и повторите действие с актуальными данными.");
      const answer=await request("action",{...data,revision});
      if(stopped)return;
      if(data.action!=="link"){
        if(loading)await loading;
        await poll();
        if (id===operation)revision=state.revision;
        if(data.action!=="doctor")setTimeout(poll,5200);
      }
      if(id===operation && dialog.open) {
        if(after)after(answer);
        else dialog.close();
      }
      if(message&&!stopped)notice(message);
    }catch(err){
      if(id===operation && dialog.open)$("error").textContent=err.message;
      else if(!stopped)notice(err.message);
    } finally{
      controls.forEach(n=>n.disabled=false);
      busy.remove();pending=false;
    }
  }
  function add(){
    const n=input("text");
    n.maxLength=32;n.pattern="[A-Za-z0-9_][A-Za-z0-9_\\-]{0,31}";n.placeholder="alex";
    const note=hint("До 32 латинских букв, цифр, дефисов и подчёркиваний. Первый знак не может быть дефисом."+
      (state.users?.some(u=>u.primary)?" Имя default занято основным ключом.":""));
    open("Добавить пользователя",form("Добавить пользователя",[field("Имя",n),note],
      ()=>changeAccess({name:n.value,primary:false},"add")));
  }
  function confirmed(u){
    return can("link") && state.running && !state.stale && !state.unavailable && state.revision &&
      !state.access_reload_failed && state.users?.some(row=>row.name===u.name && row.primary===u.primary);
  }
  function changeAccess(u,kind){
    const before=revision, rotate=kind==="rotate";
    action({action:kind,...u},null,()=>{
      // A successful CLI write can precede the next runtime access snapshot.
      // Poll only for confirmation. Never retry a write or fetch a key here.
      const progress=hint("");
      progress.role="status";
      open(u.name,progress,button("Обновить статус",poll));
      onSnapshot=()=>{
        if(confirmed(u) && state.revision!==before){
          revision=state.revision;
          open(u.name,hint(rotate?"Прокси принял новый ключ. Старая ссылка больше не подходит для новых подключений.":
            "Пользователь добавлен. Передайте ссылку только ему."),
            button(rotate?"Получить новую ссылку":"Получить ссылку и QR",()=>links(u),"primary"));
          watchAccess(u);
          return;
        }
        if(state.running && !state.stale && !state.unavailable && state.revision && state.revision!==before){
          open("Доступ изменился",hint("Пользователь не найден в новом списке. Проверьте имя и откройте нужного пользователя заново."),
            button("К пользователям",()=>dialog.close(),"primary"));
          return;
        }
        const message=state.access_reload_failed?"Прокси не применил изменения. Проверьте файл пользователей на сервере.":
          state.unavailable||state.stale||!state.running?"Нет свежих данных. Проверим снова, когда связь восстановится.":
          state.policy_reload_failed||state.policy_synced===false?"Проверьте настройки трафика. Прокси не подтвердил их применение.":
          "Ждём подтверждения от прокси. Панель обновится автоматически.";
        const text="Изменения записаны. "+message;
        if(progress.textContent!==text)progress.textContent=text;
      };
      onSnapshot();
    });
  }
  function watchAccess(u,privateData=false){
    // Invalidate even a pending request. A later healthy snapshot must not
    // restore a link or QR without another explicit click.
    onSnapshot=()=>{
      if(privateData && document.hidden){dialog.close();clean();return;}
      if(confirmed(u) && state.revision===revision)return;
      open("Ссылка скрыта",hint("Данные доступа изменились или устарели. Откройте пользователя заново, чтобы получить актуальную ссылку."),
        button("К пользователям",()=>dialog.close(),"primary"));
    };
    onSnapshot();
  }
  function links(u){
    if(pending)return;
    const id=operation;
    watchAccess(u,true);
    if(id!==operation)return;
    action({action:"link",name:u.name,primary:u.primary},null,result=>{
      const list=result.links;
      const picker=select(Object.fromEntries(list.map((v,i)=>[i,v.label])),"0");
      const code=el("canvas","qr");
      code.setAttribute("role","img");code.setAttribute("aria-label","QR-код подключения");
      const value=input("text");
      value.readOnly=true;value.hidden=true;value.ariaLabel="Персональная ссылка";value.spellcheck=false;
      const info=hint(""), feedback=el("p","copy-feedback");
      feedback.role="status";
      const reveal=button("",()=>{
        value.hidden=!value.hidden;
        setReveal();
        if(!value.hidden)value.select();
      },"icon bordered");
      function setReveal(){
        reveal.replaceChildren(icon(value.hidden?"eye":"conceal"));
        reveal.ariaLabel=reveal.title=value.hidden?"Показать ссылку":"Скрыть ссылку";
        reveal.setAttribute("aria-expanded",String(!value.hidden));
      }
      let choice=0;
      const copy=button("",async()=>{
        const attempt=++choice;
        copy.replaceChildren(icon("copy"),"Скопировать ссылку");
        copy.disabled=true;
        feedback.textContent="";
        try{
          await navigator.clipboard.writeText(value.value);
          if(attempt!==choice || !copy.isConnected)return;
          copy.replaceChildren(icon("check"),"Скопировано");
          feedback.textContent="Ссылка скопирована";
          feedback.classList.add("sr-only");
        }catch{
          if(attempt!==choice || !copy.isConnected)return;
          value.hidden=false;setReveal();value.select();
          feedback.classList.remove("sr-only");
          feedback.textContent="Скопируйте выделенную ссылку вручную.";
        }finally{
          if(attempt===choice)copy.disabled=false;
        }
      },"primary");
      const choose=()=>{
        choice++;
        const item=list[picker.value];
        value.value=item.url;
        value.hidden=true;setReveal();
        copy.replaceChildren(icon("copy"),"Скопировать ссылку");
        copy.disabled=false;
        feedback.textContent="";
        info.textContent=item.url.startsWith("tg://webproxy?") && list.some(l=>l.label==="FakeTLS")
          ? "Если WEB не откроется в Telegram, выберите FakeTLS."
          : "Откройте ссылку в Telegram и подтвердите подключение.";
        code.width=0;code.hidden=false;
        $("error").textContent="";
        try{window.mtevilQR(code,value.value);}
        catch{code.hidden=true;$("error").textContent="Не удалось создать QR-код. Используйте ссылку.";}
      };
      picker.onchange=choose;
      const sharing=el("div","sharing");
      const tools=el("div","copy-tools");
      tools.append(copy,reveal);
      const note=el("p","private-note");
      note.append(icon("lock"),"Ссылка и QR дают доступ к прокси. Передавайте их только владельцу.");
      const scan=el("div","scan");
      scan.append(el("span","","Или отсканируйте QR-код"),code);
      sharing.append(...(list.length>1?[field("Способ подключения",picker)]:[]),info,tools,value,feedback,scan,note);
      open("Доступ · "+u.name,sharing);
      choose();
      watchAccess(u,true);
    });
  }
  function userMenu(u){
    const args={name:u.name,primary:u.primary};
    const weight=input("number",u.weight,16);
    const change=form("Сохранить вес",[field("Вес Flow от 1 до 16",weight),
      hint("При загруженном канале вес 2 даёт вдвое большую долю скорости, чем вес 1. Вес привязан к имени.")],
      ()=>action({...args,action:"weight",value:+weight.value},"Настройки веса переданы прокси"));
    const confirm=(rotate)=>{
      const label=rotate?"Перевыпустить ключ":"Удалить пользователя";
      open(label+" · "+u.name,
        hint((rotate?"Старая ссылка перестанет принимать новые подключения. Выдайте пользователю новую ссылку.":"Ссылка перестанет принимать новые подключения. При повторном создании этого имени вес сохранится.")+" Текущие соединения завершатся обычным образом."),
        stack(button("Отмена",()=>userMenu(u)),button(label,()=>rotate?changeAccess(args,"rotate"):
          action({...args,action:"remove"},"Удаление записано. Дождитесь применения."),"danger")));
    };
    if(state.stale||state.unavailable||!state.running||!state.revision) return open(u.name,hint("Для изменения доступа дождитесь свежих данных."));
    open(u.name+(u.primary?" · основной ключ":""),
      ...(can("link")?[button("Ссылка и QR-код",()=>links(u),"primary")]:[]),
      spread("Соединения",state.stale?"—":num(u.active)),spread("Последняя активность",ago(u.last_seen_unix_ms)),
      spread("К клиентам за 24 ч",size(u.bytes_24h&&[u.bytes_24h[1],0])),
      spread("От клиентов за 24 ч",size(u.bytes_24h&&[u.bytes_24h[0],0])),
      spread("Трафик за 30 дней",size(u.bytes_30d)),
      ...(u.bucket_minutes>1?[hint("Данные за сутки сгруппированы с шагом "+num(u.bucket_minutes)+" мин.")]:[]),
      ...(can("weight")?[change]:[spread("Вес Flow",u.weight?"×"+u.weight:"—")]),
      ...(!can("rotate")?[]:u.primary?[hint("Основной ключ управляется на сервере.")]:[
        button("Перевыпустить ключ",()=>confirm(true)),
        button("Удалить пользователя",()=>confirm(false),"bad bordered")
      ]));
  }

  function nodeMenu(n,role){
    const pause=!n.paused;
    const label=pause?"Приостановить выход":"Возобновить работу";
    const time=t=>t?new Date(t).toLocaleString("ru-RU"):"—";
    const ms=n=>n==null?"—":num(n)+" мс";
    open(n.name,spread("Роль",role),spread("Проверка",time(n.checked_unix_ms)),
      spread("Ответ на проверку",ms(n.stale?null:n.probe_ms)),spread("До подтверждения связи",ms(n.ack_ms)),
      spread("Последнее подтверждение",time(n.ack_unix_ms)),
      hint(pause?"Новые подключения пойдут через другие выходы. Уже открытые соединения сохранятся.":"Прокси снова сможет выбирать этот выход."),
      button(label,()=>action({action:pause?"pause":"resume",node:n.node},"Изменение передано прокси"),"primary"));
  }
  function flow(){
    const choices=select({fixed:"Задать вручную",auto:"Подбирать автоматически",off:"Без ограничения"},
      state.flow_auto?"auto":state.flow_mbps>0?"fixed":"off");
    const max=input("number",state.flow_ceiling||state.flow_mbps||"",10000);
    const limit=field("Предел скорости, Мбит/с",max);
    choices.onchange=()=>{
      max.disabled=limit.hidden=choices.value==="off";
      max.required=choices.value==="fixed";
      max.placeholder=choices.value==="auto"?"Текущий предел или 100":"";
    };
    choices.onchange();
    open("Скорость Flow",form("Применить ограничение",[field("Режим",choices),limit,
      hint("При нагрузке доступная скорость распределяется между пользователями с учётом их веса.")],()=>{
        const value=choices.value==="off"?"off":choices.value==="fixed"?+max.value:("auto "+max.value).trim();
        action({action:"flow",value},"Правило скорости передано прокси");
      }));
  }
  function strategy(){
    const mode=select(short,state.strategy);
    open("Выбор выхода",form("Применить стратегию",[field("Стратегия",mode),
      hint("По порядку — первый доступный выход, остальные в резерве. По очереди — распределение новых подключений. Автовыбор учитывает качество связи.")],
      ()=>action({action:"strategy",value:mode.value},"Стратегия передана прокси")));
  }
  function updateText(){
    if(!state.available_version||!state.version)return can("doctor")?"Уточнить через «Проверить»":"Нет данных";
    const parts=v=>v.replace(/^v/,"").split(".").map(Number);
    const a=parts(state.available_version),b=parts(state.version);
    for(let i=0;i<3;i++) if(a[i]!==b[i])return a[i]>b[i]?state.available_version:"Нет новой версии";
    return "Установлена последняя";
  }
  function externalCheck(check){
    if(!check)return [spread("HTTPS из другой сети","Нет замера")];
    const labels={ok:"Сайт ответил",redirect:"Перенаправление",http_error:"Ошибка HTTP",
      dns_error:"Проверьте DNS",tls_error:"Проверьте сертификат",
      network_error:"Нет соединения",timeout:"Истекло время ожидания"};
    const stale=Date.now()-check.checked_unix_ms>3600000;
    return [spread("HTTPS из другой сети",stale?"Замер устарел":labels[check.status],
      stale?"":check.status==="ok"?"good":"warn"),
      hint(new Date(check.checked_unix_ms).toLocaleString("ru-RU")+" · "+
        (stale?labels[check.status]+". ":"")+"Проверяли только сайт. Подключение Telegram проверьте в приложении.")];
  }
  function system(){
    const {me}=state;
    open("Система и события",spread("Версия",state.version),spread("Обновление",updateText()),
      spread("Адрес в ссылке",state.public_host),
      spread("Имя сайта HTTPS",state.sni),
      ...externalCheck(state.public_check),
      spread("Промежуточный сервер ME",me?.degraded?"Проблема со связью":me?.enabled?"Включён":me?"Выключен":"—"),
      spread("Запущен",state.started_unix_ms?new Date(state.started_unix_ms).toLocaleString("ru-RU"):"—"),
      spread("Неудачные передачи",num(state.failed_sessions)),
      ...(can("doctor")?[button("Проверить соединение",doctor,"primary")]:[]),
      hint("Для обновления выполните на сервере mtevilctl update. Для возврата к предыдущей версии используйте mtevilctl rollback."),
      el("h2","","Последние события"),...(state.events?.length?state.events.map(hint):[hint("Событий пока нет.")]));
  }
  function doctor(){
    if(!csrf || pending || !can("doctor"))return;
    open("Проверка прокси");
    action({action:"doctor"},null,result=>{
      const list=el("div","checks");
      // Put actionable failures first without losing the successful timings.
      const checks=result.checks;
      for(const check of [...checks].sort((a,b)=>Number(a.ok)-Number(b.ok))){
        const tone=check.ok?"good":check.skipped?"warn":"bad";
        const text=check.ok?(check.detail||"В норме"):check.skipped?"Нет замера":"Ошибка";
        const row=spread(check.label,text,tone);
        row.firstChild.prepend(icon(check.ok?"check":"alert",tone));
        if(!check.ok && check.detail)row.append(hint(check.detail));
        list.append(row);
      }
      const passed=checks.filter(check=>check.ok).length;
      const title=checks.length?"В норме "+passed+" из "+checks.length:"Проверка прокси";
      open(title,hint("Проверка с сервера. На телефоне проверьте отправку сообщения в Telegram."),
        checks.length?list:hint("Нет результатов. Проверьте контейнер на сервере."),
        stack(button("Система и события",system),button("Повторить",doctor,"primary")));
    });
  }
  async function logout(){
    try{if(csrf)await request("logout",{});expired();}
    catch{if(!stopped)notice(passwordMode?"Не удалось выйти. Проверьте соединение и повторите.":"Не удалось выйти. Остановите панель в терминале.");}
  }
  $("account").onclick=()=>{
    if(account&&!stopped)window.mtevilAccount(account,request,expired);
  };
  const commands={add,system,doctor,flow,strategy,logout,
    close:()=>dialog.close(),
    theme:()=>{
      const next=document.documentElement.dataset.theme==="dark"?"light":"dark";
      theme(next);localStorage.setItem("mtevil-theme",next);plot();
    }};
  document.querySelectorAll("[data-action]").forEach(b=>b.onclick=commands[b.dataset.action]);
  function markSection(){
    for(const a of document.querySelectorAll("nav a")){
      if(a.hash===(location.hash==="#people"?"#people":"#main"))a.setAttribute("aria-current","location");
      else a.removeAttribute("aria-current");
    }
  }
  window.addEventListener("hashchange",markSection);
  $("query").oninput=()=>{page=0;renderUsers();};
  for (const b of document.querySelectorAll("[data-sort]"))b.onclick=()=>{
    asc=b.dataset.sort===sort?!asc:b.dataset.sort==="name";sort=b.dataset.sort;page=0;renderUsers();
  };
  for (const b of document.querySelectorAll("[data-range]"))b.onclick=()=>{
    range=Number(b.dataset.range);focusPoint=null;
    document.querySelectorAll("[data-range]").forEach(n=>n.setAttribute("aria-pressed",n===b));
    plot();
  };
  const loginForm=$("login-form"), loginError=$("login-error");
  function showPassword(visible){
    $("password").type=visible?"text":"password";
    $("reveal").setAttribute("aria-label",visible?"Скрыть пароль":"Показать пароль");
    $("reveal").replaceChildren(icon(visible?"conceal":"eye"));
  }
  function clearKey(){
    $("enrollment").hidden=true;
    $("enroll-qr").width=0;
    $("enroll-key").textContent="";
    $("manual").open=false;
    $("enroll").hidden=false;
  }
  function clearLogin(){
    clearKey();
    showPassword(false);
    loginForm.reset();
    loginError.textContent="";
    $("recovery").open=false;
  }
  function authScreen(ready){
    stopped=true;
    clearLogin();
    document.title="Вход в панель · mtevil";
    const {host}=location;
    $("login-host").textContent=host;
    loginForm.hidden=!ready;
    $("auth-retry").hidden=ready;
    $("access").hidden=false;
  }
  function remember(answer){
    if(typeof answer?.csrf!=="string"||!answer.csrf)throw Error();
    sessionStorage.setItem("mtevil-csrf",answer.csrf);
    csrf=answer.csrf;
  }
  function enrollKey({secret,uri}){
    if(typeof secret!=="string" || !secret || typeof uri!=="string" || !uri.startsWith("otpauth://totp/"))
      throw Error();
    const qr=$("enroll-qr");
    $("enroll-key").textContent=secret;
    $("enroll").hidden=true;
    $("enrollment").hidden=false;
    qr.hidden=false;
    try{window.mtevilQR(qr,uri);}
    catch{qr.hidden=true;$("manual").open=true;}
    $("enrollment").scrollIntoView({block:"nearest"});
  }
  async function submitLogin(enroll){
    if(!https||!passwordMode||!stopped||loginForm.hidden||$("signin").disabled)return;
    loginError.textContent="";
    showPassword(false);
    if(!$("login").value||!$("password").value){
      loginError.textContent="Введите логин и пароль.";
      (!$("login").value?$("login"):$("password")).focus();return;
    }
    if(!enroll&&!/^[0-9]{6}$/.test($("code").value)){
      loginError.textContent="Введите 6 цифр из приложения или настройте 2FA при первом входе.";
      $("code").focus();return;
    }
    const denied="Не удалось войти. Проверьте данные и повторите попытку.";
    if(!/^[A-Za-z0-9._@-]{1,64}$/.test($("login").value)||!/^[\s\S]{15,128}$/u.test($("password").value)){
      loginError.textContent=denied;return;
    }
    const controls=[...loginForm.elements];
    controls.forEach(n=>n.disabled=true);
    loginForm.setAttribute("aria-busy","true");
    try{
      // Only the form and the outgoing same-origin JSON body ever hold credentials.
      const response=fetch(enroll?"/api/enroll":"/api/login",{
        method:"POST",cache:"no-store",redirect:"error",mode:"same-origin",signal:AbortSignal.timeout(20000),
        headers:{"X-Mtevil-Request":"panel","Content-Type":"application/json"},
        body:JSON.stringify({login:$("login").value,password:$("password").value,
          code:enroll?undefined:$("code").value})
      });
      $("code").value="";
      if(!enroll)$("password").value="";
      const res=await response;
      if(res.status===429)loginError.textContent="Слишком много попыток. Попробуйте позже.";
      else if(res.status===401||res.status===403)loginError.textContent=denied;
      else if(!res.ok)throw Error();
      else if(enroll)enrollKey(await res.json());
      else{
        remember(await res.json());
        clearLogin();
        $("access").hidden=true;
        stopped=false;
        await poll();
      }
    }catch{
      loginError.textContent="Вход временно недоступен. Попробуйте позже.";
    }finally{
      controls.forEach(n=>n.disabled=false);
      loginForm.removeAttribute("aria-busy");
      if(loginError.textContent){
        $("password").value="";
        loginError.scrollIntoView({block:"nearest"});
      }
    }
  }
  $("reveal").onclick=()=>showPassword($("password").type==="password");
  $("hide-key").onclick=()=>{clearKey();$("code").focus();};
  $("login").oninput=clearKey;
  $("enroll").onclick=()=>submitLogin(true);
  loginForm.onsubmit=event=>{event.preventDefault();submitLogin(false);};
  $("retry").onclick=reloadRoot;
  async function start(){
    if(https){
      try{
        const res=await fetch("/api/auth",{headers:{"X-Mtevil-Request":"panel"},cache:"no-store",
          mode:"same-origin",redirect:"error",signal:AbortSignal.timeout(20000)});
        if(!res.ok)throw Error();
        const {mode}=await res.json();
        if(mode!=="password"&&mode!=="link")throw Error();
        passwordMode=mode==="password";
      }catch{token="";authScreen(false);return;}
    }
    if(passwordMode){
      token="";
      if(!csrf){authScreen(true);return;}
    }else dashboard();
    stopped=false;
    try{
      if(token && !["main","people"].includes(token))remember(await request("session",{token}));
      token="";
      await poll();
    }catch{token="";if(!stopped)health("Не удалось открыть панель",https
      ? "Запустите mtevilctl panel на сервере и откройте новую ссылку из терминала."
      : "Проверьте туннель SSH и запустите mtevilctl panel заново.","bad");}
  }
  setInterval(()=>{if(!document.hidden)poll();},5000);
  document.addEventListener("visibilitychange",()=>{
    if(!document.hidden)poll();
    else if(dialog.open)onSnapshot?.();
  });
  window.addEventListener("pagehide",()=>{
    if(passwordMode){
      document.body.classList.add("locked");
      clearView();
    }else{
      if(dialog.open)dialog.close();
      clean();
    }
  });
  window.addEventListener("pageshow",event=>{if(event.persisted&&passwordMode)reloadRoot();});
  start();
})();
