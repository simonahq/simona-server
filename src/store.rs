pub use loader_api::{CHUNK_SIZE, MAX_BLOB_SIZE, MAX_CHUNK_BODY, MAX_TEXT_INLINE, valid_blob_id};
use ring::{
    aead::*,
    digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    num::NonZeroU32,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, u16>;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).expect("OS RNG");
    bytes
}

pub fn hash(s: &str) -> String {
    hex::encode(digest::digest(&digest::SHA256, s.as_bytes()))
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const ROUNDS: NonZeroU32 = NonZeroU32::new(600000).unwrap();

#[derive(PartialEq, Clone, Serialize, Deserialize)]
pub struct Account {
    pub role: String,
    #[serde(default)]
    pub banned: bool,
    #[serde(default)]
    pub hwid: Option<String>,
    #[serde(default)]
    pub invited_by: Option<String>,
    salt: [u8; 16],
    digest: [u8; 32],
}

impl Account {
    pub fn new(password: &str) -> Self {
        let mut account = Self {
            role: loader_api::Role::default().as_str().into(),
            banned: false,
            hwid: None,
            invited_by: None,
            salt: random(),
            digest: [0; 32],
        };
        account.set_password(password);
        account
    }
    pub fn set_password(&mut self, password: &str) {
        self.salt = random();
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            &self.salt,
            password.as_bytes(),
            &mut self.digest,
        );
    }
    pub fn valid(&self, password: &str) -> bool {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            &self.salt,
            password.as_bytes(),
            &self.digest,
        )
        .is_ok()
    }
}

#[derive(PartialEq, Clone, Serialize, Deserialize)]
pub struct Database {
    pub admin: (String, Account),
    pub users: BTreeMap<String, Account>,
    #[serde(default)]
    pub drafts: BTreeMap<String, Value>,
    pub items: BTreeMap<String, Value>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BlobMeta {
    pub size: u64,
    pub sha256: String,
    pub text: bool,
    pub complete: bool,
    pub received: u64,
    pub chunks: u64,
    pub created_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RememberRecord {
    #[serde(default)]
    pub format: u8,
    pub user: String,
    pub platform: String,
    pub device_hash: String,
    pub expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub tag: String,
    pub role: String,
    pub note: String,
    pub max_uses: u32,
    pub uses: u32,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    #[serde(default)]
    pub used_by: Vec<String>,
}

#[derive(Clone, Copy)]
enum Table {
    Users,
    Drafts,
    Products,
}

impl Table {
    const fn label(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Drafts => "drafts",
            Self::Products => "products",
        }
    }
    const fn delete_sql(self) -> &'static str {
        match self {
            Self::Users => "DELETE FROM users WHERE name=?1",
            Self::Drafts => "DELETE FROM drafts WHERE name=?1",
            Self::Products => "DELETE FROM products WHERE name=?1",
        }
    }
    const fn upsert_sql(self) -> &'static str {
        match self {
            Self::Users => "INSERT OR REPLACE INTO users(name,payload) VALUES(?1,?2)",
            Self::Drafts => "INSERT OR REPLACE INTO drafts(name,payload) VALUES(?1,?2)",
            Self::Products => "INSERT OR REPLACE INTO products(name,payload) VALUES(?1,?2)",
        }
    }
    const fn select_sql(self) -> &'static str {
        match self {
            Self::Users => "SELECT name,payload FROM users",
            Self::Drafts => "SELECT name,payload FROM drafts",
            Self::Products => "SELECT name,payload FROM products",
        }
    }
}

fn sql<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(|_| 500u16)
}

struct Cipher(LessSafeKey, ring::hmac::Key);

impl Cipher {
    fn index(&self, table: Table, name: &str) -> String {
        hex::encode(
            ring::hmac::sign(&self.1, format!("{}/{name}", table.label()).as_bytes()).as_ref(),
        )
    }
    fn remember_index(&self, token_hash: &str) -> String {
        hex::encode(ring::hmac::sign(&self.1, format!("remember/{token_hash}").as_bytes()).as_ref())
    }
    fn invite_index(&self, normalized_code: &str) -> String {
        hex::encode(
            ring::hmac::sign(&self.1, format!("invite/{normalized_code}").as_bytes()).as_ref(),
        )
    }
    fn seal_bytes(&self, aad: &str, mut body: Vec<u8>) -> Result<Vec<u8>> {
        let nonce = random::<12>();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut body,
            )
            .map_err(|_| 500u16)?;
        let mut out = Vec::with_capacity(12 + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }
    fn open_bytes(&self, aad: &str, mut bytes: Vec<u8>) -> Result<Vec<u8>> {
        if bytes.len() < 28 {
            return Err(500);
        }
        let (nonce, body) = bytes.split_at_mut(12);
        let plain_len = self
            .0
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).unwrap(),
                Aad::from(aad.as_bytes()),
                body,
            )
            .map_err(|_| 500u16)?
            .len();
        bytes.drain(..12);
        bytes.truncate(plain_len);
        Ok(bytes)
    }
    fn seal<T: Serialize>(&self, aad: &str, data: &T) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(data).map_err(|_| 500u16)?;
        self.seal_bytes(aad, body)
    }
    fn open<T: DeserializeOwned>(&self, aad: &str, bytes: Vec<u8>) -> Result<T> {
        let plain = self.open_bytes(aad, bytes)?;
        serde_json::from_slice(&plain).map_err(|_| 500)
    }
}

pub struct Store {
    pub data: Database,
    conn: Connection,
    cipher: Cipher,
    signing_key: ring::signature::Ed25519KeyPair,
}

fn load_or_create_signing_key(
    conn: &Connection,
    cipher: &Cipher,
) -> Result<ring::signature::Ed25519KeyPair> {
    let existing: Option<Vec<u8>> = sql(conn
        .query_row("SELECT payload FROM signing_key WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional())?;
    let pkcs8 = match existing {
        Some(sealed) => cipher.open_bytes("signing_key", sealed)?,
        None => {
            let rng = ring::rand::SystemRandom::new();
            let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| 500u16)?;
            let sealed = cipher.seal_bytes("signing_key", doc.as_ref().to_vec())?;
            sql(conn.execute("INSERT INTO signing_key(id,payload) VALUES(1,?1)", [sealed]))?;
            doc.as_ref().to_vec()
        }
    };
    ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| 500)
}

impl Store {
    pub fn open(path: &Path, key: &[u8], initial: Option<Database>) -> Result<Self> {
        let cipher = Cipher(
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| 500u16)?),
            ring::hmac::Key::new(
                ring::hmac::HMAC_SHA256,
                ring::hmac::sign(
                    &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
                    b"loader index v1",
                )
                .as_ref(),
            ),
        );
        if path.exists() && initial.is_some() {
            return Err(409);
        }
        if !path.exists() {
            let data = match initial {
                Some(data) => data,
                None => cipher.open::<Database>(
                    "",
                    fs::read(path.with_file_name("store")).map_err(|_| 500u16)?,
                )?,
            };
            let tmp = path.with_extension(format!("{}.tmp", hex::encode(random::<8>())));
            let mut conn = sql(Connection::open(&tmp))?;
            sql(conn.execute_batch(include_str!("schema.sql")))?;
            let tx = sql(conn.transaction())?;
            sql(tx.execute(
                "INSERT INTO owner VALUES(1,?1)",
                [cipher.seal("owner", &data.admin)?],
            ))?;
            update(&tx, &cipher, Table::Users, &BTreeMap::new(), &data.users)?;
            update(&tx, &cipher, Table::Products, &BTreeMap::new(), &data.items)?;
            sql(tx.commit())?;
            drop(conn);
            fs::rename(tmp, path).map_err(|_| 500u16)?;
        }
        let conn = sql(Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        ))?;
        sql(conn.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             PRAGMA mmap_size=268435456;
             PRAGMA cache_size=-32768;",
        ))?;
        sql(conn.execute_batch(include_str!("schema.sql")))?;
        let admin = cipher.open(
            "owner",
            sql(conn.query_row("SELECT payload FROM owner WHERE id=1", [], |row| row.get(0)))?,
        )?;
        let data = Database {
            drafts: load(&conn, &cipher, Table::Drafts)?,
            admin,
            users: load(&conn, &cipher, Table::Users)?,
            items: load(&conn, &cipher, Table::Products)?,
        };
        let signing_key = load_or_create_signing_key(&conn, &cipher)?;
        Ok(Self {
            data,
            conn,
            cipher,
            signing_key,
        })
    }

    pub fn commit(&mut self, data: Database) -> Result<()> {
        if serde_json::to_vec(&data).map_err(|_| 500u16)?.len() > 8 * 1024 * 1024 {
            return Err(413);
        }
        let refs = referenced_blobs(&data);
        let old_refs = referenced_blobs(&self.data);
        let tx = sql(self.conn.transaction())?;
        update(
            &tx,
            &self.cipher,
            Table::Users,
            &self.data.users,
            &data.users,
        )?;
        update(
            &tx,
            &self.cipher,
            Table::Drafts,
            &self.data.drafts,
            &data.drafts,
        )?;
        update(
            &tx,
            &self.cipher,
            Table::Products,
            &self.data.items,
            &data.items,
        )?;
        gc_blobs(&tx, &self.cipher, &refs, &old_refs)?;
        sql(tx.commit())?;
        self.data = data;
        Ok(())
    }

    pub fn set_owner(&mut self, nick: String, account: Account) -> Result<()> {
        let admin = (nick, account);
        let payload = self.cipher.seal("owner", &admin)?;
        sql(self
            .conn
            .execute("UPDATE owner SET payload=?1 WHERE id=1", [payload]))?;
        self.data.admin = admin;
        Ok(())
    }

    pub fn put_remember(&self, token_hash: &str, rec: &RememberRecord) -> Result<()> {
        let id = self.cipher.remember_index(token_hash);
        let payload = self.cipher.seal(&format!("remember/{id}"), rec)?;
        sql(self.conn.execute(
            "INSERT OR REPLACE INTO remember_tokens(id,payload) VALUES(?1,?2)",
            params![id, payload],
        ))?;
        Ok(())
    }

    pub fn take_remember(&mut self, token_hash: &str) -> Result<Option<RememberRecord>> {
        let id = self.cipher.remember_index(token_hash);
        let tx = sql(self.conn.transaction())?;
        let row: Option<Vec<u8>> = sql(tx
            .query_row(
                "SELECT payload FROM remember_tokens WHERE id=?1",
                [&id],
                |r| r.get(0),
            )
            .optional())?;
        sql(tx.execute("DELETE FROM remember_tokens WHERE id=?1", [&id]))?;
        sql(tx.commit())?;
        match row {
            Some(bytes) => Ok(Some(self.cipher.open(&format!("remember/{id}"), bytes)?)),
            None => Ok(None),
        }
    }

    pub fn delete_remember(&self, token_hash: &str) -> Result<()> {
        let id = self.cipher.remember_index(token_hash);
        sql(self
            .conn
            .execute("DELETE FROM remember_tokens WHERE id=?1", [&id]))?;
        Ok(())
    }

    pub fn revoke_user_remember(&self, user: &str) -> Result<()> {
        let mut stmt = sql(self.conn.prepare("SELECT id,payload FROM remember_tokens"))?;
        let rows = sql(stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))?;
        let mut to_delete = Vec::new();
        for row in rows {
            let (id, bytes) = sql(row)?;
            if let Ok(rec) = self
                .cipher
                .open::<RememberRecord>(&format!("remember/{id}"), bytes)
                && rec.user == user
            {
                to_delete.push(id);
            }
        }
        drop(stmt);
        for id in to_delete {
            sql(self
                .conn
                .execute("DELETE FROM remember_tokens WHERE id=?1", [&id]))?;
        }
        Ok(())
    }

    pub fn create_invite(
        &self,
        role: &str,
        note: &str,
        max_uses: u32,
        ttl_secs: Option<u64>,
    ) -> Result<(String, InviteRecord)> {
        let raw = hex::encode(random::<12>()).to_ascii_uppercase();
        let code = format!(
            "{}-{}-{}-{}-{}-{}",
            &raw[0..4],
            &raw[4..8],
            &raw[8..12],
            &raw[12..16],
            &raw[16..20],
            &raw[20..24]
        );
        let id = self.cipher.invite_index(&raw);
        let now = now_secs();
        let rec = InviteRecord {
            tag: hex::encode(random::<4>()).to_ascii_uppercase(),
            role: role.to_owned(),
            note: note.trim().chars().take(64).collect(),
            max_uses: max_uses.clamp(1, 100),
            uses: 0,
            created_at: now,
            expires_at: ttl_secs.map(|t| now.saturating_add(t)),
            revoked: false,
            used_by: Vec::new(),
        };
        let payload = self.cipher.seal(&format!("invite/{id}"), &rec)?;
        sql(self.conn.execute(
            "INSERT INTO invites(id,payload) VALUES(?1,?2)",
            params![id, payload],
        ))?;
        Ok((code, rec))
    }

    pub fn consume_invite(&mut self, raw_code: &str, nick: &str) -> Result<InviteRecord> {
        let norm: String = raw_code
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if norm.len() != 24 {
            return Err(403);
        }
        let id = self.cipher.invite_index(&norm);
        let tx = sql(self.conn.transaction())?;
        let row: Option<Vec<u8>> = sql(tx
            .query_row("SELECT payload FROM invites WHERE id=?1", [&id], |r| {
                r.get(0)
            })
            .optional())?;
        let Some(bytes) = row else {
            return Err(403);
        };
        let mut rec: InviteRecord = self.cipher.open(&format!("invite/{id}"), bytes)?;
        let now = now_secs();
        if rec.revoked || rec.uses >= rec.max_uses || rec.expires_at.is_some_and(|e| now > e) {
            return Err(403);
        }
        rec.uses += 1;
        rec.used_by.push(nick.to_owned());
        let payload = self.cipher.seal(&format!("invite/{id}"), &rec)?;
        sql(tx.execute(
            "UPDATE invites SET payload=?1 WHERE id=?2",
            params![payload, &id],
        ))?;
        sql(tx.commit())?;
        Ok(rec)
    }

    pub fn list_invites(&self) -> Result<Vec<Value>> {
        let mut stmt = sql(self.conn.prepare("SELECT id,payload FROM invites"))?;
        let rows = sql(stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))?;
        let mut list = Vec::new();
        for row in rows {
            let (id, bytes) = sql(row)?;
            if let Ok(rec) = self
                .cipher
                .open::<InviteRecord>(&format!("invite/{id}"), bytes)
            {
                list.push(rec);
            }
        }
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(list
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .collect())
    }

    pub fn revoke_invite(&self, tag: &str) -> Result<()> {
        let mut stmt = sql(self.conn.prepare("SELECT id,payload FROM invites"))?;
        let rows = sql(stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))?;
        let mut found = None;
        for row in rows {
            let (id, bytes) = sql(row)?;
            if let Ok(mut rec) = self
                .cipher
                .open::<InviteRecord>(&format!("invite/{id}"), bytes)
                && rec.tag == tag
            {
                rec.revoked = true;
                found = Some((id, rec));
                break;
            }
        }
        drop(stmt);
        let Some((id, rec)) = found else {
            return Err(404);
        };
        let payload = self.cipher.seal(&format!("invite/{id}"), &rec)?;
        sql(self.conn.execute(
            "UPDATE invites SET payload=?1 WHERE id=?2",
            params![payload, &id],
        ))?;
        Ok(())
    }

    pub fn put_inline_blob(&mut self, bytes: &[u8], text: bool) -> Result<Value> {
        if bytes.len() as u64 > MAX_BLOB_SIZE {
            return Err(413);
        }
        let id = hex::encode(random::<16>());
        let sha256 = hex::encode(digest::digest(&digest::SHA256, bytes));
        let tx = sql(self.conn.transaction())?;
        let mut chunks = 0u64;
        if bytes.is_empty() {
            let enc = self
                .cipher
                .seal_bytes(&format!("blob/{id}/0"), Vec::new())?;
            sql(tx.execute(
                "INSERT INTO blob_chunks(id,seq,payload) VALUES(?1,?2,?3)",
                params![&id, 0i64, enc],
            ))?;
            chunks = 1;
        } else {
            for (seq, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
                let seq_i = i64::try_from(seq).map_err(|_| 400u16)?;
                let enc = self
                    .cipher
                    .seal_bytes(&format!("blob/{id}/{seq}"), chunk.to_vec())?;
                sql(tx.execute(
                    "INSERT INTO blob_chunks(id,seq,payload) VALUES(?1,?2,?3)",
                    params![&id, seq_i, enc],
                ))?;
                chunks += 1;
            }
        }
        let meta = BlobMeta {
            size: bytes.len() as u64,
            sha256: sha256.clone(),
            text,
            complete: true,
            received: bytes.len() as u64,
            chunks,
            created_at: now_secs(),
        };
        let enc_meta = self.cipher.seal(&format!("blob-meta/{id}"), &meta)?;
        sql(tx.execute(
            "INSERT INTO blobs(id,meta) VALUES(?1,?2)",
            params![&id, enc_meta],
        ))?;
        sql(tx.commit())?;
        Ok(json!({
            "blob": id,
            "size": meta.size,
            "sha256": sha256,
            "text": text
        }))
    }

    pub fn upload_init(&self, size: u64, text: bool) -> Result<Value> {
        if size > MAX_BLOB_SIZE {
            return Err(413);
        }
        let id = hex::encode(random::<16>());
        let meta = BlobMeta {
            size,
            sha256: String::new(),
            text,
            complete: false,
            received: 0,
            chunks: 0,
            created_at: now_secs(),
        };
        let enc_meta = self.cipher.seal(&format!("blob-meta/{id}"), &meta)?;
        sql(self.conn.execute(
            "INSERT INTO blobs(id,meta) VALUES(?1,?2)",
            params![&id, enc_meta],
        ))?;
        Ok(json!({"id": id, "chunk_size": CHUNK_SIZE}))
    }

    pub fn upload_chunk(&mut self, id: &str, seq: u64, data: &[u8]) -> Result<Value> {
        if !valid_blob_id(id) {
            return Err(400);
        }
        let seq_i = i64::try_from(seq).map_err(|_| 400u16)?;
        if data.len() > MAX_CHUNK_BODY {
            return Err(413);
        }
        let mut meta = self.blob_meta(id)?;
        if meta.complete || seq != meta.chunks {
            return Err(409);
        }
        let next_received = meta.received.checked_add(data.len() as u64).ok_or(413u16)?;
        if next_received > meta.size || (data.is_empty() && meta.size > 0) {
            return Err(413);
        }
        let tx = sql(self.conn.transaction())?;
        let enc = self
            .cipher
            .seal_bytes(&format!("blob/{id}/{seq}"), data.to_vec())?;
        sql(tx.execute(
            "INSERT INTO blob_chunks(id,seq,payload) VALUES(?1,?2,?3)",
            params![id, seq_i, enc],
        ))?;
        meta.received = next_received;
        meta.chunks += 1;
        let enc_meta = self.cipher.seal(&format!("blob-meta/{id}"), &meta)?;
        sql(tx.execute(
            "UPDATE blobs SET meta=?1 WHERE id=?2",
            params![enc_meta, id],
        ))?;
        sql(tx.commit())?;
        Ok(json!({"received": meta.received, "chunks": meta.chunks}))
    }

    pub fn upload_finish(&self, id: &str) -> Result<Value> {
        if !valid_blob_id(id) {
            return Err(400);
        }
        let mut meta = self.blob_meta(id)?;
        if meta.complete {
            return Ok(json!({
                "blob": id,
                "size": meta.size,
                "sha256": meta.sha256,
                "text": meta.text
            }));
        }
        if meta.received != meta.size {
            return Err(400);
        }
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut is_text = meta.text;
        for seq in 0..meta.chunks {
            let bytes = self.read_chunk_raw(id, seq)?;
            if is_text && bytes.contains(&0) {
                is_text = false;
            }
            ctx.update(&bytes);
        }
        if meta.size == 0 && meta.chunks == 0 {
            let enc = self
                .cipher
                .seal_bytes(&format!("blob/{id}/0"), Vec::new())?;
            sql(self.conn.execute(
                "INSERT INTO blob_chunks(id,seq,payload) VALUES(?1,?2,?3)",
                params![id, 0i64, enc],
            ))?;
            meta.chunks = 1;
        }
        let sha256 = hex::encode(ctx.finish());
        meta.sha256 = sha256.clone();
        meta.text = is_text;
        meta.complete = true;
        let enc_meta = self.cipher.seal(&format!("blob-meta/{id}"), &meta)?;
        sql(self.conn.execute(
            "UPDATE blobs SET meta=?1 WHERE id=?2",
            params![enc_meta, id],
        ))?;
        Ok(json!({
            "blob": id,
            "size": meta.size,
            "sha256": sha256,
            "text": is_text
        }))
    }

    pub fn blob_meta(&self, id: &str) -> Result<BlobMeta> {
        if !valid_blob_id(id) {
            return Err(400);
        }
        let row: Option<Vec<u8>> = sql(self
            .conn
            .query_row("SELECT meta FROM blobs WHERE id=?1", [id], |r| r.get(0))
            .optional())?;
        let bytes = row.ok_or(404u16)?;
        self.cipher.open(&format!("blob-meta/{id}"), bytes)
    }

    pub fn read_chunk_raw(&self, id: &str, seq: u64) -> Result<Vec<u8>> {
        if !valid_blob_id(id) {
            return Err(400);
        }
        let seq_i = i64::try_from(seq).map_err(|_| 400u16)?;
        let row: Option<Vec<u8>> = sql(self
            .conn
            .query_row(
                "SELECT payload FROM blob_chunks WHERE id=?1 AND seq=?2",
                params![id, seq_i],
                |r| r.get(0),
            )
            .optional())?;
        let bytes = row.ok_or(404u16)?;
        self.cipher.open_bytes(&format!("blob/{id}/{seq}"), bytes)
    }

    pub fn read_blob_text(&self, id: &str) -> Result<String> {
        let meta = self.blob_meta(id)?;
        if !meta.complete {
            return Err(409);
        }
        if meta.size > MAX_TEXT_INLINE {
            return Err(413);
        }
        let mut out = Vec::with_capacity(meta.size as usize);
        for seq in 0..meta.chunks {
            out.extend_from_slice(&self.read_chunk_raw(id, seq)?);
        }
        String::from_utf8(out).map_err(|_| 415)
    }

    pub fn raw_token(&self, item: &str, blob: &str, hash: &str) -> String {
        hex::encode(
            ring::hmac::sign(
                &self.cipher.1,
                format!("raw/{item}/{blob}/{hash}").as_bytes(),
            )
            .as_ref(),
        )
    }

    pub fn verify_raw_token(&self, item: &str, blob: &str, hash: &str, token: &str) -> bool {
        let Ok(token) = hex::decode(token) else {
            return false;
        };
        ring::hmac::verify(
            &self.cipher.1,
            format!("raw/{item}/{blob}/{hash}").as_bytes(),
            &token,
        )
        .is_ok()
    }

    pub fn update_token(&self, platform: &str, blob: &str, sha256: &str) -> String {
        hex::encode(
            ring::hmac::sign(
                &self.cipher.1,
                format!("update/{platform}/{blob}/{sha256}").as_bytes(),
            )
            .as_ref(),
        )
    }

    pub fn verify_update_token(&self, platform: &str, blob: &str, sha256: &str, token: &str) -> bool {
        let Ok(token) = hex::decode(token) else {
            return false;
        };
        ring::hmac::verify(
            &self.cipher.1,
            format!("update/{platform}/{blob}/{sha256}").as_bytes(),
            &token,
        )
        .is_ok()
    }

    pub fn portal_token(&self, nick: &str) -> String {
        let full = hex::encode(
            ring::hmac::sign(&self.cipher.1, format!("portal/{nick}").as_bytes()).as_ref(),
        );
        full[..24].to_owned()
    }

    pub fn verify_portal_token(&self, nick: &str, token: &str) -> bool {
        let expected = self.portal_token(nick);
        if expected.len() != token.len() {
            return false;
        }
        let diff = expected
            .bytes()
            .zip(token.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        diff == 0
    }

    pub fn set_client_release(&self, platform: &str, version: &str, blob: &str) -> Result<Value> {
        if !matches!(platform, "linux" | "windows") {
            return Err(400);
        }
        if !loader_api::valid_semver(version) {
            return Err(400);
        }
        let meta = self.blob_meta(blob)?;
        if !meta.complete {
            return Err(409);
        }
        let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
        for seq in 0..meta.chunks {
            let chunk = self.read_chunk_raw(blob, seq)?;
            hasher.update(&chunk);
        }
        let sha256 = hex::encode(hasher.finish().as_ref());
        let updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| 500u16)?
            .as_secs();
        let record = json!({
            "platform": platform,
            "version": version,
            "blob": blob,
            "size": meta.size,
            "sha256": sha256,
            "updated_at": updated_at
        });
        let sealed = self.cipher.seal(&format!("release/{platform}"), &record)?;
        sql(self.conn.execute(
            "INSERT INTO client_releases(platform,payload) VALUES(?1,?2)
             ON CONFLICT(platform) DO UPDATE SET payload=excluded.payload",
            params![platform, sealed],
        ))?;
        Ok(record)
    }

    pub fn get_client_release(&self, platform: &str) -> Result<Option<Value>> {
        if !matches!(platform, "linux" | "windows") {
            return Ok(None);
        }
        let row: Option<Vec<u8>> = sql(self
            .conn
            .query_row(
                "SELECT payload FROM client_releases WHERE platform=?1",
                [platform],
                |r| r.get(0),
            )
            .optional())?;
        match row {
            Some(bytes) => Ok(Some(
                self.cipher.open(&format!("release/{platform}"), bytes)?,
            )),
            None => Ok(None),
        }
    }

    pub fn list_client_releases(&self) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for platform in ["linux", "windows"] {
            if let Some(rec) = self.get_client_release(platform)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn blob_chunks_count(&self, id: &str) -> Result<u64> {
        let meta = self.blob_meta(id)?;
        if !meta.complete {
            return Err(409);
        }
        Ok(meta.chunks)
    }

    pub fn read_blob_bytes(&self, id: &str) -> Result<Vec<u8>> {
        let meta = self.blob_meta(id)?;
        if !meta.complete {
            return Err(409);
        }
        let mut out = Vec::with_capacity(meta.size.min(MAX_BLOB_SIZE) as usize);
        for seq in 0..meta.chunks {
            out.extend_from_slice(&self.read_chunk_raw(id, seq)?);
        }
        Ok(out)
    }

    pub fn sign_response(&self, body: &[u8]) -> String {
        hex::encode(self.signing_key.sign(body).as_ref())
    }

    pub fn signing_public_key_hex(&self) -> String {
        use ring::signature::KeyPair;
        hex::encode(self.signing_key.public_key().as_ref())
    }

    pub fn log(&self, record: &Value) -> Result<()> {
        sql(self.conn.execute(
            "INSERT INTO events(payload) VALUES(?1)",
            [self.cipher.seal("event", record)?],
        ))?;
        Ok(())
    }

    pub fn events(&self) -> Result<Value> {
        let mut stmt = sql(self
            .conn
            .prepare("SELECT payload FROM events ORDER BY id DESC LIMIT 1000"))?;
        let rows = sql(stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)))?;
        let logs: Result<Vec<Value>> = rows
            .map(|row| self.cipher.open("event", sql(row)?))
            .collect();
        Ok(json!({"events": logs?}))
    }
}

fn collect_refs(files: &serde_json::Map<String, Value>, refs: &mut BTreeSet<String>) {
    for val in files.values() {
        if let Some(id) = val["blob"].as_str()
            && valid_blob_id(id)
        {
            refs.insert(id.to_owned());
        }
    }
}

fn referenced_blobs(db: &Database) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    for draft in db.drafts.values() {
        if let Some(files) = draft["files"].as_object() {
            collect_refs(files, &mut refs);
        }
    }
    for item in db.items.values() {
        if let Some(files) = item["files"].as_object() {
            collect_refs(files, &mut refs);
        }
    }
    refs
}

fn gc_blobs(
    tx: &Connection,
    cipher: &Cipher,
    refs: &BTreeSet<String>,
    old_refs: &BTreeSet<String>,
) -> Result<()> {
    let mut protected = refs.clone();
    {
        let mut rel_stmt = sql(tx.prepare("SELECT platform,payload FROM client_releases"))?;
        let rel_rows = sql(rel_stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))?;
        for row in rel_rows {
            let (platform, bytes) = sql(row)?;
            if let Ok(rec) = cipher.open::<Value>(&format!("client-release/{platform}"), bytes)
                && let Some(blob) = rec["blob"].as_str()
                && valid_blob_id(blob)
            {
                protected.insert(blob.to_owned());
            }
        }
    }

    let mut stmt = sql(tx.prepare("SELECT id,meta FROM blobs"))?;
    let rows = sql(stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    }))?;
    let now = now_secs();
    let mut to_delete = Vec::new();
    for row in rows {
        let (id, meta_bytes) = sql(row)?;
        if protected.contains(&id) {
            continue;
        }
        let Ok(meta) = cipher.open::<BlobMeta>(&format!("blob-meta/{id}"), meta_bytes) else {
            to_delete.push(id);
            continue;
        };
        if (meta.complete && old_refs.contains(&id))
            || now.saturating_sub(meta.created_at) > loader_api::UPLOAD_RETENTION_SECS
        {
            to_delete.push(id);
        }
    }
    drop(stmt);
    for id in to_delete {
        sql(tx.execute("DELETE FROM blob_chunks WHERE id=?1", [&id]))?;
        sql(tx.execute("DELETE FROM blobs WHERE id=?1", [&id]))?;
    }
    Ok(())
}

fn update<T: Serialize + PartialEq>(
    db: &Connection,
    cipher: &Cipher,
    table: Table,
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
) -> Result<()> {
    let del_sql = table.delete_sql();
    let put_sql = table.upsert_sql();
    for name in old.keys().filter(|n| !new.contains_key(*n)) {
        sql(db.execute(del_sql, [cipher.index(table, name)]))?;
    }
    for (name, value) in new {
        if old.get(name) == Some(value) {
            continue;
        }
        let index = cipher.index(table, name);
        let bytes = cipher.seal(&format!("{}/{index}", table.label()), &(name, value))?;
        sql(db.execute(put_sql, params![index, bytes]))?;
    }
    Ok(())
}

fn load<T: DeserializeOwned>(
    db: &Connection,
    cipher: &Cipher,
    table: Table,
) -> Result<BTreeMap<String, T>> {
    let mut stmt = sql(db.prepare(table.select_sql()))?;
    let rows = sql(stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    }))?;
    rows.map(|row| {
        let (name, bytes) = sql(row)?;
        let pair: (String, T) = cipher.open(&format!("{}/{name}", table.label()), bytes)?;
        if cipher.index(table, &pair.0) != name {
            return Err(500);
        }
        Ok(pair)
    })
    .collect()
}
