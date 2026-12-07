'use strict';
window.risvexCodePrompt=(message)=>new Promise(resolve=>{
 const dialog=document.createElement('dialog');dialog.style.cssText='max-width:420px;width:calc(100% - 48px);padding:30px;background:#101b2b;color:#edf4fc;border:1px solid #38516b;border-radius:16px;font:15px/1.6 system-ui;box-shadow:0 24px 90px #0009';
 dialog.innerHTML='<form><div style="color:#7dd3fc;font-size:12px;letter-spacing:2px">RISVEX SECURITY</div><h2 style="color:#fff;margin:12px 0">Check your email</h2><p data-copy></p><label>Verification code<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{8}" minlength="8" maxlength="8" required style="display:block;box-sizing:border-box;width:100%;padding:14px;margin:12px 0 20px;background:#081321;color:#fff;border:1px solid #38516b;border-radius:8px;font-size:24px;letter-spacing:5px"></label><button type="submit" style="padding:12px 18px;border:0;border-radius:8px;background:#7dd3fc;color:#07111f;font-weight:700">Verify code</button> <button type="button" data-cancel style="padding:12px 18px;border:1px solid #38516b;border-radius:8px;background:transparent;color:#edf4fc">Cancel</button><p style="font-size:12px;color:#9fb2c9">Codes expire in 10 minutes. To request another, cancel and submit your request again.</p></form>';
 dialog.querySelector('[data-copy]').textContent=message;document.body.append(dialog);const finish=value=>{dialog.close();dialog.remove();resolve(value);};dialog.querySelector('form').onsubmit=e=>{e.preventDefault();finish(dialog.querySelector('input').value);};dialog.querySelector('[data-cancel]').onclick=()=>finish(null);dialog.oncancel=e=>{e.preventDefault();finish(null);};dialog.showModal();dialog.querySelector('input').focus();
});
window.risvexOtpFetch=async(url,options)=>{
 let response=await fetch(url,options),body=await response.clone().json();if(!body.otpRequired)return response;
 const id=body.otpId,original=JSON.parse(options.body||'{}');let copy=body.message;
 for(let attempts=0;attempts<5;attempts++){
  const code=await window.risvexCodePrompt(copy);if(code===null)throw Error('Verification cancelled. Submit the request again to send a new code.');
  response=await fetch(url,{...options,signal:AbortSignal.timeout(30000),body:JSON.stringify({...original,otpId:id,otpCode:code})});body=await response.clone().json();
  if(body.code!=='OTP_INVALID')return response;copy=body.error;
 }
 throw Error('Verification attempts exhausted. Request a new code.');
};
