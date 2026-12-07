import test from 'node:test';import assert from 'node:assert/strict';
import {newOtp,otpDigest,binding} from '../lib/otp.js';
import {template} from '../lib/mail.js';
test('email codes use eight digits and keyed, challenge-specific digests',()=>{
 const old=process.env.SETTINGS_ENCRYPTION_KEY;process.env.SETTINGS_ENCRYPTION_KEY='unit-test-key-only';
 try{const codes=new Set(Array.from({length:100},newOtp));assert.equal(codes.size,100);for(const c of codes)assert.match(c,/^\d{8}$/);assert.notEqual(otpDigest('a','12345678'),otpDigest('b','12345678'));assert.notEqual(otpDigest('a','12345678'),otpDigest('a','87654321'));}finally{if(old===undefined)delete process.env.SETTINGS_ENCRYPTION_KEY;else process.env.SETTINGS_ENCRYPTION_KEY=old;}
});
test('codes bind to account, browser session, purpose and exact requested action',()=>{
 const req={session:{id:'session'},body:{password:'private value',otpId:'ignored',otpCode:'ignored'}},user={id:'user',password_hash:'hash'};
 const a=binding(req,user,'password-change');assert.equal(a,binding({...req,body:{password:'private value'}},user,'password-change'));
 assert.notEqual(a,binding({...req,session:{id:'other'}},user,'password-change'));
 assert.notEqual(a,binding({...req,body:{password:'other value'}},user,'password-change'));
 assert.notEqual(a,binding(req,user,'login'));assert.notEqual(a,binding(req,{...user,password_hash:'new hash'},'password-change'));
});
test('email redesign has compact branding, readable codes and escaped links',()=>{
 const m=template('otp',{code:'01234567',purpose:'login'});assert.ok(m.html.includes('01234567'));assert.ok(m.text.includes('01234567'));assert.ok(m.html.includes('width="44"'));assert.ok(m.html.includes('Expires in 10 minutes'));assert.throws(()=>template('otp',{code:'<script>'}));assert.ok(!template('reset','<script>').html.includes('<script>'));
});
