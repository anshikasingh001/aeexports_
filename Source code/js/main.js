// AE EXPORTS public website interactions: navigation, reveal effects and cookie notice only.
const menuButton=document.querySelector('.menu-toggle');
const nav=document.querySelector('.nav-links');
if(menuButton&&nav){
  menuButton.addEventListener('click',()=>{const open=nav.classList.toggle('open');menuButton.setAttribute('aria-expanded',String(open));menuButton.textContent=open?'✕':'☰';});
  nav.querySelectorAll('a').forEach(link=>link.addEventListener('click',()=>{nav.classList.remove('open');menuButton.setAttribute('aria-expanded','false');menuButton.textContent='☰';}));
}
const revealItems=document.querySelectorAll('.reveal');
revealItems.forEach((el,index)=>{if(index%4===1)el.classList.add('delay-1');if(index%4===2)el.classList.add('delay-2');});
if('IntersectionObserver' in window){
  const observer=new IntersectionObserver((entries,instance)=>{entries.forEach(entry=>{if(entry.isIntersecting){entry.target.classList.add('is-visible');instance.unobserve(entry.target);}});},{threshold:.12,rootMargin:'0px 0px -35px 0px'});
  revealItems.forEach(item=>observer.observe(item));
}else{revealItems.forEach(item=>item.classList.add('is-visible'));}
(function(){
  const key='ae_exports_cookie_choice_v1';let saved=null;
  try{saved=localStorage.getItem(key);}catch(error){}
  if(saved)return;
  const notice=document.createElement('div');notice.className='cookie-notice';notice.setAttribute('role','dialog');notice.setAttribute('aria-label','Cookie preferences');
  notice.innerHTML='<p><strong>Cookie preferences</strong><br>This website uses essential browser storage for basic preferences. Optional analytics or advertising technologies are not enabled by this notice. Read our <a href="cookie-policy.html">Cookie Policy</a> and <a href="privacy-policy.html">Privacy Policy</a>.</p><div class="cookie-actions"><button type="button" class="primary" data-choice="accept">Accept</button><button type="button" data-choice="reject">Reject optional cookies</button></div>';
  document.body.appendChild(notice);notice.style.display='block';
  notice.querySelectorAll('button').forEach(button=>button.addEventListener('click',()=>{try{localStorage.setItem(key,button.dataset.choice);}catch(error){}notice.remove();}));
})();

// Shared social links: managed from /admin and reflected across every public page.
(async function syncSocialLinks(){
  const platforms=[
    ['facebook','f','Facebook'],['instagram','◎','Instagram'],['linkedin','in','LinkedIn'],
    ['youtube','▶','YouTube'],['x','𝕏','X'],['pinterest','p','Pinterest']
  ];
  try{
    const response=await fetch('https://api.aeexports.com/api/social-links',{headers:{'Accept':'application/json'},cache:'no-store'});
    if(!response.ok)return;
    const data=await response.json();
    const links=data.links||{};
    const active=platforms.filter(([key])=>typeof links[key]==='string'&&links[key].trim());
    document.querySelectorAll('.top-social,.footer-social').forEach(group=>{
      if(!active.length){
        group.querySelectorAll('a').forEach(a=>{if(a.getAttribute('href')==='#'){a.removeAttribute('href');a.setAttribute('aria-disabled','true');a.style.opacity='.55';}});
        return;
      }
      group.replaceChildren();
      active.forEach(([key,icon,label])=>{
        const a=document.createElement('a');a.href=links[key].trim();a.target='_blank';a.rel='noopener noreferrer';
        a.setAttribute('aria-label',label);a.title=label;a.dataset.socialPlatform=key;a.textContent=icon;group.appendChild(a);
      });
    });
  }catch(error){/* Keep the page usable if the API is temporarily unavailable. */}
})();


// Public content managed from the authenticated admin dashboard.
(async function syncEditableSiteSettings(){
  try{
    const response=await fetch('https://api.aeexports.com/api/site-settings',{headers:{'Accept':'application/json'},cache:'no-store'});
    if(!response.ok)return;
    const data=await response.json(),content=data.content||{},settings=data.settings||{};
    const hero=document.querySelector('.hero-copy h1');
    if(hero&&content.heroHeading)hero.textContent=content.heroHeading;
    const desc=document.querySelector('.hero-copy p');
    if(desc&&content.heroDescription)desc.textContent=content.heroDescription;
    const primary=document.querySelector('.hero-buttons .btn:not(.btn-ghost)');
    if(primary){
      if(content.primaryLabel)primary.textContent=content.primaryLabel+' →';
      if(content.primaryLink)primary.href=content.primaryLink;
    }
    const email=content.contactEmail||settings.businessEmail;
    const phone=content.contactPhone||settings.phone;
    if(email){
      document.querySelectorAll('a[href^="mailto:"]').forEach(a=>{a.href='mailto:'+email;if(a.textContent.includes('@'))a.textContent=a.textContent.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/ig,email);});
    }
    if(phone){
      document.querySelectorAll('a[href^="tel:"]').forEach(a=>{a.href='tel:'+phone.replace(/[^\d+]/g,'');if(a.textContent.match(/\+?\d[\d\s()-]{7,}/))a.textContent=a.textContent.replace(/\+?\d[\d\s()-]{7,}/,phone);});
    }
  }catch(error){/* Keep the static website content as fallback. */}
})();
