/* 兩支手機同步：Firebase 匿名登入 + Firestore。
 * 只有組隊模式會載入這個檔案；單機模式完全不碰網路。
 *
 * 資料放在 teams/{六位數代碼}，一隊一份：
 *   members  加入這一隊的手機（最多兩支）
 *   lineOf   哪支手機走哪一條線 { uid: 'pho' | 'hun' }
 *   其餘     兩支手機共用的進度：stage、keys、hints、merged、overlapOpen、ending、epoch
 *
 * 下面這段 config 本來就會出現在網頁上，不是密碼；能不能讀寫由 firestore.rules 決定。
 */
const SDK = 'https://www.gstatic.com/firebasejs/13.4.0/';
const CONFIG = {
  apiKey: 'AIzaSyBqRQAil5IuNnWL65kghZdvQ4oXyUf3wxQ',
  authDomain: 'ntu-rebirth.firebaseapp.com',
  projectId: 'ntu-rebirth',
  storageBucket: 'ntu-rebirth.firebasestorage.app',
  messagingSenderId: '85486723217',
  appId: '1:85486723217:web:f86a60d041e4c45e329f30',
};

const randCode = () => String(Math.floor(Math.random() * 900000) + 100000);

export async function connect() {
  const [{ initializeApp }, A, F] = await Promise.all([
    import(SDK + 'firebase-app.js'),
    import(SDK + 'firebase-auth.js'),
    import(SDK + 'firebase-firestore.js'),
  ]);
  const app = initializeApp(CONFIG);
  const auth = A.getAuth(app);
  await auth.authStateReady();
  if (!auth.currentUser) await A.signInAnonymously(auth);
  const uid = auth.currentUser.uid;
  const db = F.getFirestore(app);
  const ref = (code) => F.doc(db, 'teams', code);

  return {
    uid,

    /** 開新隊伍，回傳代碼。init 是一開始的共用進度。 */
    async create(init) {
      for (let i = 0; i < 8; i++) {
        const code = randCode();
        const ok = await F.runTransaction(db, async (tx) => {
          const s = await tx.get(ref(code));
          if (s.exists()) return false;
          tx.set(ref(code), { ...init, code, members: [uid], lineOf: {} });
          return true;
        });
        if (ok) return code;
      }
      throw new Error('busy');
    },

    /**
     * 加入隊伍。回傳 { data } 或 { error: 'missing' | 'full', lineOf }。
     * takeover 給了路線（'pho' / 'hun'），代表這支手機要接手那條線（換手機、換瀏覽器時用）。
     */
    join(code, takeover) {
      return F.runTransaction(db, async (tx) => {
        const s = await tx.get(ref(code));
        if (!s.exists()) return { error: 'missing' };
        const d = s.data();
        const members = d.members || [];
        const lineOf = d.lineOf || {};
        if (members.includes(uid)) return { data: d };
        if (members.length < 2) {
          tx.update(ref(code), { members: [...members, uid] });
          return { data: { ...d, members: [...members, uid] } };
        }
        if (!takeover) return { error: 'full', lineOf };
        const old = members.find((m) => lineOf[m] === takeover) || members.find((m) => !lineOf[m]) || members[0];
        const next = members.map((m) => (m === old ? uid : m));
        const nextLines = { ...lineOf };
        delete nextLines[old];
        nextLines[uid] = takeover;
        tx.update(ref(code), { members: next, lineOf: nextLines });
        return { data: { ...d, members: next, lineOf: nextLines } };
      });
    },

    /** 選路線。隊友已經選走就回傳 false。 */
    claim(code, line) {
      return F.runTransaction(db, async (tx) => {
        const s = await tx.get(ref(code));
        if (!s.exists()) return false;
        const lineOf = s.data().lineOf || {};
        if (Object.keys(lineOf).some((u) => u !== uid && lineOf[u] === line)) return false;
        tx.update(ref(code), { ['lineOf.' + uid]: line });
        return true;
      });
    },

    /** 部分更新，key 可以用 a.b 指到 map 裡面。 */
    update(code, patch) {
      return F.updateDoc(ref(code), patch);
    },

    /** 即時監看；回傳取消監看的函式。 */
    watch(code, onData, onError) {
      return F.onSnapshot(ref(code), { includeMetadataChanges: true },
        (s) => onData(s.exists() ? s.data() : null, s.metadata), onError);
    },
  };
}
