const AL='ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const DAY=86400000, VN=7*3600000, N=3;
function period(now){return Math.floor((now+VN)/(DAY*N));}
function periodStart(p){return p*DAY*N-VN;}
function fmt(ms){const d=new Date(ms+VN);return String(d.getUTCDate()).padStart(2,'0')+'/'+String(d.getUTCMonth()+1).padStart(2,'0')+'/'+d.getUTCFullYear();}
async function hmac(key,msg){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);return new Uint8Array(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(msg)));}
async function pw(env,p){const b=await hmac(env.SITE_SECRET,'pw:'+p);let s='';for(let i=0;i<8;i++)s+=AL[b[i]%AL.length];return s.slice(0,4)+'-'+s.slice(4);}
async function tok(env,p){const b=await hmac(env.SITE_SECRET,'ck:'+p);return Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join('');}
function norm(s){return String(s||'').toUpperCase().replace(/[^A-Z0-9]/g,'');}
const CSS='body{font-family:system-ui,Arial,sans-serif;background:#f5f5f4;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}.c{background:#fff;border-radius:14px;padding:28px;max-width:380px;width:90%;box-shadow:0 2px 14px rgba(0,0,0,.1)}a{color:#1e3a8a;font-weight:600}h1{font-size:20px;margin:0 0 6px}p{color:#57534e;font-size:14px;line-height:1.5}input{width:100%;box-sizing:border-box;padding:11px;border:1px solid #d6d3d1;border-radius:8px;font-size:16px;margin:10px 0}button{width:100%;padding:11px;border:0;border-radius:8px;background:#1e3a8a;color:#fff;font-size:16px;cursor:pointer}.e{color:#b91c1c;font-size:14px}.k{font-size:26px;font-weight:700;letter-spacing:2px;background:#eff6ff;border-radius:8px;padding:10px;text-align:center;margin:6px 0 12px}';
function page(title,body,status){return new Response('<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>'+title+'</title><style>'+CSS+'</style></head><body><div class="c">'+body+'</div></body></html>',{status:status||200,headers:{'content-type':'text/html;charset=utf-8','cache-control':'private, no-store','x-robots-tag':'noindex'}});}
function loginForm(err){return page('Nhóm BHXH SOS - Đăng nhập','<h1>Nhóm BHXH SOS</h1><p>Nhập mật khẩu truy cập do nhóm gửi để xem nội dung.</p><p>Chưa có mật khẩu? Nhắn Zalo <a href=\"https://zalo.me/0915268096\">0915.268.096</a> để nhận mật khẩu.</p>'+(err?'<p class="e">Mật khẩu chưa đúng hoặc đã hết hạn. Vui lòng nhập lại.</p>':'')+'<form method="post" action="/dang-nhap"><input name="mk" placeholder="Mật khẩu" autocomplete="off" autofocus><button>Vào trang</button></form>',err?401:200);}
function adminForm(err){return page('Quản trị','<h1>Quản trị</h1><p>Nhập mã quản trị để xem mật khẩu hiện tại.</p>'+(err?'<p class="e">Mã quản trị chưa đúng.</p>':'')+'<form method="post" action="/quan-tri"><input type="password" name="code" placeholder="Mã quản trị" autocomplete="off" autofocus><button>Xem mật khẩu</button></form>',err?401:200);}
export default {
 async fetch(request, env){
  const url=new URL(request.url);
  if(!env.SITE_SECRET||!env.ADMIN_CODE){return page('Chưa cấu hình','<h1>Chưa cấu hình</h1><p>Chưa cài khóa bí mật. Trang tạm thời đóng.</p>',503);}
  const now=Date.now(), p=period(now);
  if(url.pathname==='/quan-tri'){
   if(request.method!=='POST')return adminForm(false);
   const f=await request.formData();
   if(String(f.get('code')||'')!==env.ADMIN_CODE)return adminForm(true);
   const cur=await pw(env,p), nxt=await pw(env,p+1);
   return page('Mật khẩu hiện tại','<h1>Mật khẩu hiện tại</h1><p>Dùng từ '+fmt(periodStart(p))+' đến hết '+fmt(periodStart(p+1)-1)+':</p><div class="k">'+cur+'</div><p>Mật khẩu kỳ sau, dùng từ '+fmt(periodStart(p+1))+' đến hết '+fmt(periodStart(p+2)-1)+':</p><div class="k">'+nxt+'</div><p>Mật khẩu tự đổi lúc 0 giờ (giờ Việt Nam) mỗi 3 ngày. Gửi cho nhóm vào ngày đầu kỳ mới.</p>');
  }
  if(url.pathname==='/dang-nhap'&&request.method==='POST'){
   const f=await request.formData();
   if(norm(f.get('mk'))!==norm(await pw(env,p)))return loginForm(true);
   const secs=Math.max(60,Math.floor((periodStart(p+1)-now)/1000));
   return new Response(null,{status:303,headers:{'location':'/','set-cookie':'bhxhsos_auth='+await tok(env,p)+'; Path=/; Max-Age='+secs+'; HttpOnly; Secure; SameSite=Lax','cache-control':'private, no-store'}});
  }
  const m=(request.headers.get('cookie')||'').match(/(?:^|; )bhxhsos_auth=([0-9a-f]+)/);
  if(!m||m[1]!==await tok(env,p))return loginForm(false);
  const r=await env.ASSETS.fetch(request);
  const h=new Headers(r.headers);h.set('cache-control','private, no-store');h.set('x-robots-tag','noindex');
  return new Response(r.body,{status:r.status,statusText:r.statusText,headers:h});
 }
};
