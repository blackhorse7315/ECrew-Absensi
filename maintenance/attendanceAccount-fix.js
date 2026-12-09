const {onCall,HttpsError}=require('firebase-functions/v2/https');
const {FieldValue}=require('firebase-admin/firestore');
const {auth,base,emailFor,uidFor,directory}=require('./common');
exports.attendanceAccount=onCall({region:'asia-southeast2'},async req=>{
 if(req.auth?.token.attendanceRole!=='admin') throw new HttpsError('permission-denied','Admin absensi diperlukan');
 const {action,data}=req.data||{};
 if(!data||typeof data!=='object'||!['string','number'].includes(typeof data.id)||! /^[0-9]+(?:\.[0-9]+)?$/.test(String(data.id))) throw new HttpsError('invalid-argument','ID tidak valid');
 const id=String(data.id),uid=uidFor(id),ref=base.collection('users').doc(id),dir=base.collection('directory').doc(id);
 try{
  if(action==='delete') {try{await auth.updateUser(uid,{disabled:true});await auth.revokeRefreshTokens(uid);}catch(e){if(e.code!=='auth/user-not-found')throw e;}await ref.delete();await dir.delete();return {ok:true};}
  if(action!=='save')throw Error('Action tidak dikenal');
  const old=await ref.get();
  if(data.linkIntent==='explicit'){
   if(!old.exists)throw Error('Karyawan tidak ditemukan');
   if(typeof data.cvLink!=='string'||typeof data.cvMenuName!=='string')throw Error('Link tidak valid');
   if(data.cvLink && !/^https?:\/\//i.test(data.cvLink))throw Error('Gunakan URL HTTP/HTTPS');
   await ref.update({cvLink:data.cvLink,cvMenuName:data.cvMenuName,password:FieldValue.delete()});
   return {ok:true};
  }
  const d={};
  for(const k of ['id','name','dob','rank','jabatan','divisi','email','username','profilePic','signature'])if(data[k]!==undefined)d[k]=data[k];
  if(!d.username||!d.name)throw Error('Username dan nama wajib');
  if(['admin','news'].includes(String(d.username).trim().toLowerCase()))throw Error('Username terlarang');
  const email=emailFor(d.username),password=data.password;
  if(password&&(typeof password!=='string'||password.length<12))throw Error('Password minimal 12 karakter');
  if(old.exists){
   if(password&&data.passwordIntent!=='explicit')throw Error('Refresh aplikasi sebelum mengganti password');
   const account=await auth.getUser(uid);if(account.customClaims?.attendanceRole!=='user')throw Error('Akun bukan karyawan absensi');
   const changes={};if(account.email!==email)changes.email=email;if(password)changes.password=password;
   if(Object.keys(changes).length)await auth.updateUser(uid,changes);
   if(password)await auth.revokeRefreshTokens(uid);
  }else{
   if(!password)throw Error('Password awal wajib');
   await auth.createUser({uid,email,password,disabled:false});await auth.setCustomUserClaims(uid,{attendanceRole:'user',attendanceId:d.id});
   for(const k of ['cvLink','cvMenuName'])if(typeof data[k]==='string')d[k]=data[k];
  }
  const batch=ref.firestore.batch();
  batch.set(ref,{...d,password:FieldValue.delete()},{merge:true});
  batch.set(dir,directory(d),{merge:true});
  await batch.commit();return {ok:true};
 }catch(e){console.error('attendance account operation failed',e.code||e.message);throw new HttpsError('failed-precondition',String(e.message||'Operasi gagal'));}
});
