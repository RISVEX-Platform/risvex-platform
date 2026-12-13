/* RISVEX launch interface interactions. This preview has no backend integration. */
(function(){
  'use strict';
  const menuButton=document.querySelector('[data-menu-toggle]');
  const mobileMenu=document.querySelector('[data-mobile-menu]');
  if(menuButton&&mobileMenu){
    menuButton.addEventListener('click',()=>{const open=mobileMenu.classList.toggle('open');menuButton.setAttribute('aria-expanded',String(open));menuButton.setAttribute('aria-label',open?'Close menu':'Open menu')});
    mobileMenu.querySelectorAll('a').forEach(a=>a.addEventListener('click',()=>{mobileMenu.classList.remove('open');menuButton.setAttribute('aria-expanded','false')}));
  }
  const backdrop=document.querySelector('#coming-soon-dialog');
  const close=backdrop&&backdrop.querySelector('[data-close-dialog]');
  let previousFocus=null;
  function openComingSoon(context){
    if(!backdrop)return;
    previousFocus=document.activeElement;
    const detail=backdrop.querySelector('[data-coming-context]');
    if(detail) detail.textContent=context?`${context} is being prepared. This preview does not submit requests or execute security actions.`:'This feature is being prepared. The public preview does not execute backend actions.';
    backdrop.classList.add('show');backdrop.setAttribute('aria-hidden','false');document.body.classList.add('modal-open');close?.focus();
  }
  function closeComingSoon(){if(!backdrop)return;backdrop.classList.remove('show');backdrop.setAttribute('aria-hidden','true');document.body.classList.remove('modal-open');previousFocus?.focus()}
  document.addEventListener('click',e=>{
    const action=e.target.closest('[data-coming-soon]');
    if(action){e.preventDefault();openComingSoon(action.getAttribute('data-coming-soon')||'This feature');}
  });
  backdrop?.querySelectorAll('[data-close-dialog]').forEach(button=>button.addEventListener('click',closeComingSoon));
  backdrop?.addEventListener('click',e=>{if(e.target===backdrop)closeComingSoon()});
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&backdrop?.classList.contains('show'))closeComingSoon();
    if(e.key==='Tab'&&backdrop?.classList.contains('show')){const focusable=Array.from(backdrop.querySelectorAll('button:not([disabled]),a[href]'));if(!focusable.length)return;const first=focusable[0],last=focusable[focusable.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus()}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus()}}
  });
  const contact=document.querySelector('#contact-form');
  contact?.addEventListener('submit',e=>{
    e.preventDefault();
    if(!contact.reportValidity())return;
    openComingSoon('Contact-form delivery');
  });
  const auth=document.querySelector('#auth-preview-form');
  auth?.addEventListener('submit',e=>{e.preventDefault();if(!auth.reportValidity())return;openComingSoon('Secure account access')});
  const docsFilter=document.querySelector('[data-doc-filter]');
  docsFilter?.addEventListener('input',e=>{
    const term=e.target.value.toLowerCase().trim();let count=0;
    document.querySelectorAll('[data-doc-entry]').forEach(item=>{const match=item.textContent.toLowerCase().includes(term);item.hidden=!match;if(match)count++});
    const empty=document.querySelector('[data-doc-empty]');if(empty)empty.hidden=count!==0;
  });
  document.querySelectorAll('[data-demo-tab]').forEach(tab=>tab.addEventListener('click',()=>{
    const selected=tab.getAttribute('data-demo-tab');
    document.querySelectorAll('[data-demo-tab]').forEach(t=>{const active=t===tab;t.classList.toggle('active',active);t.setAttribute('aria-selected',String(active))});
    document.querySelectorAll('[data-demo-view]').forEach(view=>view.hidden=view.getAttribute('data-demo-view')!==selected);
  }));
  const findingsFilter=document.querySelector('[data-findings-filter]');
  findingsFilter?.addEventListener('input',e=>{
    const needle=e.target.value.toLowerCase().trim();let visible=0;
    document.querySelectorAll('[data-finding-row]').forEach(row=>{const hit=row.textContent.toLowerCase().includes(needle);row.hidden=!hit;if(hit)visible++});
    const empty=document.querySelector('[data-findings-empty]');if(empty)empty.hidden=visible!==0;
  });
  if('IntersectionObserver' in window&&!window.matchMedia('(prefers-reduced-motion: reduce)').matches){
    const observer=new IntersectionObserver(entries=>{for(const entry of entries){if(entry.isIntersecting){entry.target.classList.add('visible');observer.unobserve(entry.target)}}},{threshold:.08,rootMargin:'0px 0px -20px 0px'});
    document.querySelectorAll('.reveal').forEach(el=>observer.observe(el));
  }else document.querySelectorAll('.reveal').forEach(el=>el.classList.add('visible'));
})();
