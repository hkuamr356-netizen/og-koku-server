# OG KOKU Server — apna server, Railway pe

Ye OG KOKU ka apna backend hai. Invite-only login, common group (lobby),
1-on-1 private chat, admin invite/ban, disappearing messages — sab isme hai.
Koi library install nahi karni, sirf Node.js chahiye.

## Railway pe deploy kaise karein

1. Is folder ko GitHub pe ek nayi repo mein push karo
   (ya Railway CLI: `railway init` phir `railway up`).
2. Railway dashboard → New Project → Deploy from GitHub repo → ye repo choose karo.
3. Service ke **Variables** mein ye daalo:
   - `ADMIN_USER` = tumhara username (jaise `rahul`) — ye owner account banega
   - `ADMIN_PASS` = owner ka strong password (kisi ko mat batao)
   - `INVITE_CODE` = master invite code jo tum doston ko doge (jaise koi secret word)
   - `JWT_SECRET` = koi lambi random line (token ki chaabi)
4. Railway khud `node server.js` chala dega. Settings → Networking →
   **Generate Domain** dabao, tumhe ek URL milega jaise
   `https://og-koku-server-production.up.railway.app`
5. Wahi URL OG KOKU app mein server setting mein daalna hai.
6. Check karne ke liye browser mein URL kholo — `{"ok":true,...}` dikhna chahiye.

## Kaun kaise ghusega

- Tum `ADMIN_USER`/`ADMIN_PASS` se login karoge — tum **owner** ho.
- Dost app mein Register karega: username + password + invite code
  (master `INVITE_CODE`, ya app ke andar admin panel se bana ek-baar-wala code).
- Bina invite code ke koi register nahi kar sakta.

## Sach wali baatein (limits)

- **Railway ki free disk temporary hai.** Server restart/redeploy hua toh
  `data.json` (users + chat history) reset ho sakta hai. Pakka data chahiye
  toh Railway mein **Volume** jodo aur `DATA_FILE` ko volume ke path pe set
  karo (jaise `/data/data.json`), ya baad mein database lagao.
- Abhi **end-to-end encryption nahi hai** (Phase 3). Message server se hoke
  jata hai, HTTPS pe encrypted raste mein, par server padh sakta hai.
- Password server pe hash (scrypt) mein rakha hai, plain nahi.
- Ek server = ek jagah. Zyada users aaye toh Railway plan badhana padega.

## Local test

```
ADMIN_USER=rahul ADMIN_PASS=test1234 INVITE_CODE=MASTER node server.js
```
Phir browser mein `http://localhost:3000/api/health` kholo.
