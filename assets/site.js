const menuButton=document.querySelector('[data-menu]');
const nav=document.querySelector('[data-nav]');
if(menuButton&&nav){menuButton.addEventListener('click',()=>{const open=nav.classList.toggle('open');menuButton.setAttribute('aria-expanded',String(open));menuButton.setAttribute('aria-label',open?'Close navigation':'Open navigation')});nav.querySelectorAll('a').forEach(link=>link.addEventListener('click',()=>{nav.classList.remove('open');menuButton.setAttribute('aria-expanded','false')}));}
document.querySelectorAll('[data-year]').forEach(el=>el.textContent=String(new Date().getFullYear()));
const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches;
const revealEls=document.querySelectorAll('[data-reveal]');
if(reduced||!('IntersectionObserver'in window))revealEls.forEach(el=>el.classList.add('visible'));else{const observer=new IntersectionObserver(entries=>entries.forEach(entry=>{if(entry.isIntersecting){entry.target.classList.add('visible');observer.unobserve(entry.target)}}),{threshold:.12});revealEls.forEach(el=>observer.observe(el));}
if('serviceWorker'in navigator&&location.hostname==='dayoebe.github.io')window.addEventListener('load',()=>navigator.serviceWorker.register('/service-worker.js').catch(()=>{}));

const config=window.PORTFOLIO_CONFIG||{};
const gaId=typeof config.ga4MeasurementId==='string'?config.ga4MeasurementId.trim():'';
if(/^G-[A-Z0-9]+$/.test(gaId)){window.dataLayer=window.dataLayer||[];window.gtag=function(){dataLayer.push(arguments)};gtag('js',new Date());gtag('config',gaId,{anonymize_ip:true});window.addEventListener('load',()=>setTimeout(()=>{const script=document.createElement('script');script.async=true;script.src=`https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(gaId)}`;document.head.append(script)},8000));}
const track=(name,params={})=>{if(typeof window.gtag==='function')window.gtag('event',name,params)};
document.querySelectorAll('[data-conversion]').forEach(el=>el.addEventListener('click',()=>track(el.dataset.conversion,{link_url:el.href||'',page_path:location.pathname})));
const form=document.querySelector('[data-inquiry-form]');
if(form){form.addEventListener('submit',()=>track('generate_lead',{form_name:'project_inquiry'}));const query=new URLSearchParams(location.search);const requested=query.get('service');const select=form.querySelector('[name="project_type"]');const labels={'laravel-development':'Laravel development','custom-software-development':'Custom business software','saas-development':'SaaS application','api-integration':'API or AI integration','legacy-application-rescue':'Application maintenance or rescue','software-agency-partnerships':'Software agency partnership'};if(select&&requested&&labels[requested])select.value=labels[requested];if(query.get('sent')==='1'){const note=document.createElement('p');note.className='form-success';note.setAttribute('role','status');note.textContent='Thank you. Your project inquiry was sent successfully.';form.prepend(note);}}
