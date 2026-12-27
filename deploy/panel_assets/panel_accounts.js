"use strict";
(() => {
  const $=id=>document.getElementById(id);
  const dialog=$("accounts-modal"), content=$("account-content"), back=$("account-back");
  const title=$("accounts-title"), result=$("account-result"), error=$("account-error");
  const roles={viewer:"Наблюдатель",operator:"Оператор",admin:"Администратор"};
  const rights={
    viewer:"Видит состояние сети и список пользователей без ссылок.",
    operator:"Проверяет соединения, меняет скорость, вес и маршруты. Не видит ключи.",
    admin:"Управляет прокси, ключами пользователей и доступом к панели."
  };
  const labels={self:"Мой профиль",create:"Добавить аккаунт",edit:"Изменить аккаунт",
    revoke:"Завершить все сеансы",reset_2fa:"Сбросить 2FA",disable:"Отключить доступ",
    enable:"Включить доступ",delete:"Удалить аккаунт"};
  const effects={
    self:"После изменений войдите заново на всех устройствах.",
    create:"Передайте логин и пароль лично. При первом входе нужно нажать «Настроить 2FA».",
    edit:"После изменений потребуется новый вход на всех устройствах.",
    revoke:"Все сеансы этого аккаунта завершатся. Логин, пароль и 2FA сохранятся.",
    reset_2fa:"Сеансы завершатся. Передайте новый пароль владельцу. При входе ему нужно заново настроить 2FA.",
    disable:"Сеансы завершатся. Владелец не сможет войти, пока вы не включите доступ.",
    enable:"Владелец снова сможет войти в панель.",
    delete:"Все сеансы завершатся. Восстановить этот аккаунт будет нельзя."
  };
  const saved={create:"Аккаунт создан. При первом входе нужно настроить 2FA.",
    edit:"Аккаунт обновлён.",revoke:"Сеансы завершены.",reset_2fa:"При следующем входе нужно настроить 2FA.",
    disable:"Доступ отключён.",enable:"Доступ включён.",delete:"Аккаунт удалён."};
  const notices=new Set([
    "Проверьте пароль и права доступа.","Слишком много попыток. Повторите позже.",
    "Этот логин уже занят.","Достигнут лимит в 128 учётных записей.",
    "Запись изменилась. Откройте список заново.","Для сброса 2FA укажите другой пароль.",
    "Сохраните хотя бы одного действующего администратора с настроенной 2FA."
  ]);
  let generation=0;

  function el(tag,cls="",text=""){
    const node=document.createElement(tag);
    node.className=cls;
    node.textContent=text;
    return node;
  }
  function button(text,click,cls="bordered"){
    const b=el("button",cls,text);
    b.type="button";b.onclick=click;
    return b;
  }
  function wipe(){
    for(const input of content.querySelectorAll("input"))input.value="";
  }
  function clear(){
    generation++;
    wipe();
    content.replaceChildren();
    title.textContent=result.textContent=error.textContent="";
    back.hidden=true;
    back.onclick=null;
    back.disabled=false;
    dialog.removeAttribute("aria-busy");
  }
  function close(){
    clear();
    if(dialog.open)dialog.close();
  }
  window.mtevilAccountClose=close;
  $("accounts-close").onclick=close;
  dialog.onclose=()=>{if(!dialog.open)clear();};
  function show(heading,previous,...children){
    clear();
    title.textContent=heading;
    back.hidden=!previous;
    back.onclick=previous;
    content.append(...children);
    if(!dialog.open)dialog.showModal();
    title.focus({preventScroll:true});
    dialog.scrollTop=0;
    return generation;
  }
  function identity(row,own=false){
    const who=el("span","account-identity");
    const state=!row.enabled?"Отключён":row.ready?"2FA настроена":"2FA не настроена";
    const text=el("span");
    text.append(el("span","account-name",row.login),
      el("span","secondary",(own?"Мой профиль · ":"")+roles[row.role]));
    const initial=el("span","initial",row.login[0].toUpperCase());
    initial.setAttribute("aria-hidden","true");
    who.append(initial,text);
    if(!own)who.append(el("span","account-state "+(!row.enabled?"bad":row.ready?"good":"warn"),state));
    return who;
  }
  function rowButton(row,click,own=false){
    const b=button("",click,"account-row");
    if(own)b.id="account-self";
    const arrow=el("span","account-arrow","›");
    arrow.setAttribute("aria-hidden","true");
    b.append(identity(row,own),arrow);
    return b;
  }
  function field(form,name,label,input,description){
    input.id="account-input-"+name;
    input.name=name;
    const group=el("div");
    const caption=el("label","",label);
    caption.htmlFor=input.id;
    group.append(caption,input);
    if(description){
      description.id=input.id+"-hint";
      input.setAttribute("aria-describedby",description.id);
      group.append(description);
    }
    form.append(group);
    return input;
  }
  function password(form,name,label,optional=false){
    const input=el("input");
    input.type="password";
    input.autocomplete=name==="current"?"current-password":"new-password";
    input.required=!optional;
    const hint=name==="current"?null:el("p","hint",optional
      ?"От 15 до 128 символов. Оставьте пустым, чтобы сохранить пароль."
      :"От 15 до 128 символов.");
    return field(form,name,label,input,hint);
  }

  window.mtevilAccount=(account,request,onReauth)=>{
    if(location.protocol!=="https:"||!account)return;
    const admin=account.role==="admin";
    const own=()=>edit("self",account);
    const home=()=>list();

    async function list(message=""){
      if(!admin)return own();
      const seq=show("Учётные записи",null,rowButton(account,own,true));
      result.textContent=message;
      const loading=el("p","hint","Загружаем список…");
      content.append(loading);
      try{
        const {accounts}=await request("accounts");
        if(generation!==seq||!dialog.open)return;
        loading.remove();
        const others=accounts.filter(row=>row.id!==account.id);
        const create=button("Добавить аккаунт",()=>edit("create"),"primary");
        create.id="account-create";
        const line=el("div","line account-heading");
        line.append(el("span","muted","Другие аккаунты · "+others.length),create);
        const rows=el("div","account-list");
        for(const row of others)rows.append(rowButton(row,()=>menu(row)));
        content.append(line,rows);
      }catch{
        if(generation!==seq||!dialog.open)return;
        loading.remove();
        error.textContent="Не удалось загрузить список аккаунтов.";
        content.append(button("Повторить",home));
      }
    }

    function menu(row){
      if(!admin||row.id===account.id)return;
      const actions=el("div","account-options");
      for(const action of ["edit","revoke","reset_2fa",row.enabled?"disable":"enable","delete"]){
        const b=button(labels[action],()=>edit(action,row),action==="delete"?"bad bordered":"bordered");
        b.dataset.accountAction=action;
        actions.append(b);
      }
      show("Аккаунт",home,identity(row),actions);
    }

    function edit(action,row){
      const self=action==="self", create=action==="create", reset=action==="reset_2fa";
      if(!self&&(!admin||row?.id===account.id))return;
      const fields=create||self||action==="edit";
      const form=el("form");
      form.id="account-form";
      form.method="post";
      form.noValidate=true;
      form.autocomplete="off";
      let login,role,pass;
      if(fields){
        login=field(form,"login","Логин",el("input"));
        login.autocomplete=self?"username":"off";
        login.autocapitalize="none";
        login.spellcheck=false;
        login.required=true;
        login.value=row?.login||"";
        if(!self){
          const hint=el("p","hint");
          role=field(form,"role","Роль",el("select"),hint);
          for(const [key,name] of Object.entries(roles))role.add(new Option(name,key));
          role.value=row?.role||"viewer";
          role.onchange=()=>{hint.textContent=rights[role.value];};
          role.onchange();
        }
      }
      if(fields||reset)pass=password(form,"password",create?"Пароль для входа":
        reset?"Новый временный пароль":"Новый пароль",!reset&&!create);
      const current=password(form,"current","Ваш текущий пароль");
      const danger=["delete","disable","reset_2fa"].includes(action);
      const submit=el("button",danger?"danger":"primary",create?"Создать аккаунт":
        fields?"Сохранить изменения":labels[action]);
      submit.id="account-submit";submit.type="submit";
      form.append(el("p","hint",effects[action]),submit);
      const previous=create||self?(admin?home:null):()=>menu(row);
      const seq=show(labels[action],previous,...(self||create?[]:[identity(row)]),form);
      function invalid(field,message){
        error.textContent=message;
        field.focus();
        error.scrollIntoView({block:"nearest"});
      }
      form.onsubmit=async event=>{
        event.preventDefault();
        if(generation!==seq||!dialog.open||submit.disabled)return;
        error.textContent="";
        if(login&&!/^[A-Za-z0-9._@-]{1,64}$/.test(login.value))
          return invalid(login,"Введите от 1 до 64 латинских букв, цифр или знаков . _ @ -");
        if(pass&&(pass.value||pass.required)&&(!/^[\s\S]{15,128}$/u.test(pass.value)||!/\S/.test(pass.value)))
          return invalid(pass,"Для нового пароля нужно от 15 до 128 символов.");
        if(fields&&!create&&login.value===row.login&&!pass.value&&(!role||role.value===row.role))
          return invalid(login,"Сначала внесите изменения.");
        if(!current.value)return invalid(current,"Подтвердите действие своим текущим паролем.");
        const controls=[...form.elements,back];
        controls.forEach(n=>n.disabled=true);
        dialog.setAttribute("aria-busy","true");
        try{
          const pending=request("accounts",{
            action,current:current.value,
            ...(row?{id:row.id,version:row.version}:{}),
            ...(login?{login:login.value}:{}),
            ...(role?{role:role.value}:{}),
            ...(pass?{password:pass.value}:{})
          });
          current.value="";
          if(pass)pass.value="";
          const answer=await pending;
          if(!answer?.ok)throw Error();
          if(answer.reauth||self){close();onReauth();return;}
          if(generation===seq&&dialog.open)await list(saved[action]);
        }catch(e){
          if(generation!==seq||!dialog.open)return;
          error.textContent=notices.has(e.message)?e.message:
            "Не удалось сохранить изменения. Проверьте данные и обновите список.";
          error.scrollIntoView({block:"nearest"});
        }finally{
          current.value="";
          if(pass)pass.value="";
          if(generation===seq){
            controls.forEach(n=>n.disabled=false);
            dialog.removeAttribute("aria-busy");
          }
        }
      };
    }

    if(admin)home();else own();
  };
})();
