# VeriCert Project - Comprehensive Codebase Analysis

**Project**: VeriCert - Digital Certificate Verification System for Government of Jharkhand  
**Primary Language**: Node.js (Express) + JavaScript (Frontend)  
**Deployment**: Render (containerized)  
**Database**: PostgreSQL (NeonDB)  
**Blockchain**: Ethereum (Sepolia testnet)  
**Verifiable Credentials**: W3C VC Data Model with Ed25519 signatures  

---

## 1. PROJECT OVERVIEW

VeriCert is a blockchain-based digital certificate verification system designed to:
- Issue tamper-proof digital certificates with blockchain anchoring
- Verify certificates using blockchain hashes and Verifiable Credentials (VCs)
- Support legacy certificate import and verification
- Provide admin dashboard for managing institutions
- Enable universities to manage their own certificate issuance

**Key Technologies**:
- **Blockchain**: Ethereum with smart contracts (Sepolia testnet)
- **DIDs/VCs**: Ed25519-based DIDs with W3C VC JWT format
- **Database**: PostgreSQL (NeonDB)
- **OCR**: OCR.space API for PDF text extraction
- **PDF Handling**: pdf-lib (generation), pdf-parse (reading)
- **Encryption**: AES-256-GCM for private key storage

---

## 2. BACKEND API ENDPOINTS

### 2.1 Authentication & Session Management

#### `POST /auth/login`
- **Purpose**: Unified login for admin and university users
- **Request Body**:
  ```json
  {
    "role": "admin" | "university",
    "username": "string (admin only)",
    "email": "string (university only)",
    "password": "string"
  }
  ```
- **Response**:
  ```json
  {
    "role": "admin" | "university",
    "admin": { "id", "username", "display_name" } | "university": { "id", "email", "name", "public_address", "forcePasswordChange" },
    "token": "JWT token"
  }
  ```
- **Auth Method**: JWT in Authorization header, query param, or httpOnly cookie
- **Status**: ✅ **WORKING**

#### `POST /auth/logout`
- **Purpose**: Clear authentication cookie
- **Status**: ✅ **WORKING**

---

### 2.2 University Management (Admin)

#### `POST /admin/universities/register`
- **Purpose**: Admin registers a new university
- **Request Body**:
  ```json
  {
    "name": "string",
    "email": "string"
  }
  ```
- **Response**:
  ```json
  {
    "id": "number",
    "email": "string",
    "password": "generated password",
    "publicAddress": "wallet address",
    "contractAddress": "contract address"
  }
  ```
- **Details**:
  - Generates random wallet for university
  - Sets `force_password_change = TRUE`
  - Encrypts private key with AES-256-GCM
  - Returns temporary password
- **Status**: ✅ **WORKING**

#### `GET /admin/universities`
- **Purpose**: List all registered universities with stats
- **Response**: Array of universities with blacklist status and certificate counts
- **Status**: ✅ **WORKING**

#### `POST /admin/universities/:id/blacklist`
- **Purpose**: Blacklist a university (prevents verification)
- **Request Body**: `{ "reason": "string" }`
- **Alert Type**: `university_blacklisted`
- **Status**: ✅ **WORKING**

#### `DELETE /admin/universities/:id/blacklist`
- **Purpose**: Remove university from blacklist
- **Status**: ✅ **WORKING**

---

### 2.3 University Self-Service

#### `POST /universities/register`
- **Purpose**: University self-registration
- **Request Body**:
  ```json
  {
    "name": "string",
    "email": "string",
    "password": "string",
    "provider_url": "optional",
    "contract_address": "optional",
    "wallet_private_key": "optional"
  }
  ```
- **Details**: Generates wallet if not provided
- **Status**: ✅ **WORKING**

#### `POST /universities/login`
- **Purpose**: University login (legacy endpoint)
- **Note**: Admin login uses unified `/auth/login`
- **Status**: ⚠️ **IN PROGRESS** (consider consolidation)

#### `POST /universities/change-password` (Protected)
- **Purpose**: Force password change on first login
- **Auth**: JWT required
- **Request Body**: `{ "newPassword": "string (min 8 chars)" }`
- **Status**: ✅ **WORKING**

#### `GET /universities/me/balance` (Protected)
- **Purpose**: Get wallet balance of authenticated university
- **Response**:
  ```json
  {
    "address": "wallet address",
    "balanceWei": "big int string",
    "balanceEther": "decimal string",
    "network": { "chainId", "name" }
  }
  ```
- **Status**: ✅ **WORKING**

#### `GET /universities/me/chain-context` (Protected)
- **Purpose**: Diagnostic endpoint showing blockchain context
- **Response**: Wallet info, provider, contract, recent certificates
- **Status**: ✅ **WORKING** (diagnostic)

---

### 2.4 Certificate Issuance

#### `POST /issue` (Protected, multipart)
- **Purpose**: Issue single certificate with blockchain anchoring
- **Authentication**: JWT token required
- **Form Data**:
  ```
  prn_number: "student ID"
  name: "student name"
  title: "course/degree title"
  subject_id: "subject identifier"
  base_pdf: "optional PDF file"
  ```
- **Process**:
  1. Generate PDF without QR → compute `hash1`
  2. Generate PDF with QR containing `hash1` → compute `hash2`
  3. Create W3C VerifiableCredential JWT with both hashes
  4. Store `hash2` on blockchain via smart contract
  5. Save to NeonDB with `tx_hash`
  6. Broadcast to admin dashboard via SSE

- **Response**:
  ```json
  {
    "vcJwt": "W3C VC JWT",
    "blockchainStatus": "pending|stored|error",
    "hash1": "shader of PDF without QR",
    "hash2": "sha256 of final PDF with QR",
    "txHash": "blockchain tx hash",
    "chainId": "Ethereum chain ID",
    "networkName": "Sepolia",
    "explorerTxUrl": "link to etherscan",
    "pdfBase64": "base64 PDF",
    "pdfFileName": "certificate-{prn}.pdf"
  }
  ```
- **Blockchain**: Calls `storeCredentialHash(hash2)` on smart contract
- **DID/VC**: Uses university's EdDSA DID to sign VC JWT
- **Status**: ✅ **WORKING**

#### `POST /issue/bulk` (Protected, multipart)
- **Purpose**: Bulk issue certificates from CSV/XLSX
- **File Format**: CSV or XLSX with columns: `prn_number, name, title, subject_id`
- **Response**: ZIP file containing:
  - Individual PDFs: `certificate-{prn}.pdf`
  - `summary.json`: Full details of each certificate
  - `summary.csv`: Tabular summary
- **Process**: Same as `/issue` but in batch, returns ZIP attached for download
- **Status**: ✅ **WORKING**

#### `POST /issue/bulk/preview` (Protected)
- **Purpose**: Preview bulk file before processing
- **Response**: `{ "total": number, "sample": first 5 rows }`
- **Status**: ✅ **WORKING**

#### `POST /issue/bulk/start` (Protected)
- **Purpose**: Start async batch job
- **Response**: `{ "jobId": string, "total": number }`
- **Details**: Returns immediately; processing happens in background
- **Status**: ✅ **WORKING**

#### `GET /issue/bulk/status/:jobId` (Protected)
- **Purpose**: Check async job progress
- **Response**: `{ "id", "status": "queued|processing|completed|failed", "current", "total", "error" }`
- **Status**: ✅ **WORKING**

#### `GET /issue/bulk/download/:jobId` (Protected)
- **Purpose**: Download completed job ZIP
- **Status**: ✅ **WORKING**

---

### 2.5 Certificate Verification

#### `GET /verify/:hash`
- **Purpose**: Verify certificate by hash (public endpoint)
- **URL Params**: `hash` can be `hash1` or `hash2`
- **Response**:
  ```json
  {
    "isValid": boolean,
    "statusMsg": "success/revoked/inconsistent message",
    "matchedBy": "hash1|hash2",
    "name": "student name",
    "prn": "student ID",
    "title": "course title",
    "subject_id": "subject ID",
    "university_id": number,
    "university_name": "university name",
    "hash1": "hash",
    "hash2": "hash",
    "vcJwt": "credential",
    "credentialSubject": { "id", "name", "title", "subject_id", "hash1", "hash2" },
    "credentialStatus": "credential status object",
    "vcHash1MatchesDB": boolean,
    "vcHash2MatchesDB": boolean,
    "isRevoked": boolean on blockchain,
    "contractAddress": "smart contract address",
    "txHash": "blockchain tx hash",
    "chainId": number,
    "networkName": "Sepolia",
    "explorerTxUrl": "etherscan link"
  }
  ```
- **Verification Logic**:
  1. Check both `hash1` and `hash2` in database
  2. Verify VC JWT signature using issuer DID
  3. Compare hashes from VC with database values
  4. Check blockchain `isRevoked` status
  5. Return consistency status
- **Alert Recording**: Records alerts:
  - `not_found`: Hash not in database
  - `mismatch`: Hash mismatch (potential forgery)
  - `revoked`: Certificate revoked on blockchain
- **Status**: ✅ **WORKING**

#### `POST /verify` (multipart)
- **Purpose**: Verify uploaded PDF file
- **File**: PDF file upload (max 950KB)
- **Process**:
  1. Compute `hash2` of uploaded PDF
  2. Try modern certificate match:
     - Direct hash lookup
     - OCR extraction and fuzzy matching
     - DID signature verification
  3. If modern fails, try legacy certificate matching with scoring
  4. Return multi-mode response

- **Response Modes**:
  - **Modern mode**: Blockchain-anchored certificates
    ```json
    {
      "mode": "modern",
      "isValid": boolean,
      "verificationTier": "description",
      "redirect": "/certificate-details.html?hash=...",
      "hash1": "from DB",
      "hash2": "computed",
      "ocrVerified": boolean,
      "blockchainRevoked": boolean,
      "matchedBy": "hash2|ocr-fields"
    }
    ```
  - **Legacy mode**: Legacy certificate matching with scoring
    ```json
    {
      "mode": "legacy",
      "autoRedirect": boolean,
      "topScore": 0-1,
      "extracted": { "prn", "name", "title", "subject_id" },
      "candidates": [ { "id", "name", "title", "subject_id", "score", "has_hash", "has_signature" } ],
      "matchedTier": "DB only|Hashed|Signed|Compromised"
    }
    ```

- **OCR Features**:
  - Uses OCR.Space API for PDF text extraction
  - Extracts: PRN, Student Name, Course Title, Subject ID
  - Fuzzy matching to database records
- **Status**: ✅ **WORKING**

---

### 2.6 Legacy Certificate Management

#### `POST /legacy/preview` (Protected)
- **Purpose**: Preview legacy CSV before import
- **File**: CSV with columns: `name, title, subject_id, issued_on`
- **Response**: `{ "total": number, "sample": first 25 rows }`
- **Status**: ✅ **WORKING**

#### `POST /legacy/deploy` (Protected)
- **Purpose**: Deploy legacy certificates to database
- **Details**:
  - Inserts into `legacy_certificates` table
  - No blockchain anchoring (legacy-only)
  - Sets initial status to `imported`
- **Response**: `{ "inserted": number, "total": number }`
- **Status**: ✅ **WORKING**

#### `POST /legacy/backfill` (Protected)
- **Purpose**: Hash and sign existing legacy certificates
- **Process**:
  1. Find unsigned legacy certificates
  2. Canonicalize each row (deterministic JSON)
  3. Compute SHA256 hash
  4. Sign with university's DID using EdDSA
  5. Update with signature, hash, signing timestamp
- **Updates**: Sets `legacy_hash`, `did_signature`, `signed_at`, status to `signed`
- **Response**: `{ "processed": number, "signed": number }`
- **Status**: ✅ **WORKING**

#### `GET /legacy/verify/:id` (Public)
- **Purpose**: Verify legacy certificate by database ID
- **Response**:
  ```json
  {
    "id": number,
    "university_id": number,
    "university_name": "name",
    "name": "student name",
    "title": "course title",
    "subject_id": "subject ID",
    "issued_on": "date",
    "legacy_hash": "computed hash",
    "recomputed_hash": "recomputed hash",
    "hashMatch": boolean,
    "signatureValid": boolean,
    "tier": "DB only|Hashed|Signed|Compromised (hash mismatch)",
    "did_signature": "JWS signature",
    "signed_at": "timestamp",
    "canonical_version": 1
  }
  ```
- **Verification Tiers**:
  - **DB only**: No hash maintained
  - **Hashed**: Hash computed and matches recomputed
  - **Signed**: Hash matches and EdDSA signature valid
  - **Compromised**: Hash mismatch detected
- **Status**: ✅ **WORKING**

#### `POST /legacy/manual-verify` (Public)
- **Purpose**: Manual lookup of legacy certificate
- **Request Body**: `{ "name", "title", "subject_id", "student_id" }`
- **Response**: Redirect to details page if found, with match confidence and tier
- **Status**: ✅ **WORKING**

---

### 2.7 Admin Dashboard

#### `GET /admin/stats`
- **Purpose**: Dashboard statistics and security metrics
- **Response**:
  ```json
  {
    "universities": number,
    "certificates": number,
    "blacklisted": number,
    "dailyCertificates": number,
    "weeklyGrowth": "percentage",
    "topInstitution": "name",
    "topInstitutionCount": number,
    "alertCounts": {
      "not_found": number,
      "mismatch": number (forgeries),
      "revoked": number,
      "today_total": number,
      "forgeries_today": number,
      "pdf_forgeries": number,
      "total_all_alerts": number
    },
    "totalAlerts": number,
    "successRate": "percentage"
  }
  ```
- **Forgery Tracking**: Uses `mismatch` alert type for hash inconsistencies
- **Status**: ✅ **WORKING**

#### `GET /admin/alerts`
- **Purpose**: Get recent security alerts
- **Query Params**: `limit` (default 50, max 200)
- **Response**: Array of `{ id, type, details, created_at }`
- **Alert Types**:
  - `not_found`: Hash lookup failed
  - `not_found_pdf`: PDF hash not in database
  - `mismatch`: Hash mismatch (potential forgery)
  - `revoked`: Certificate revoked on blockchain
  - `university_blacklisted`: Admin action
  - `university_unblacklisted`: Admin action
- **Status**: ✅ **WORKING**

#### `GET /api/recent-activity`
- **Purpose**: Timeline of system activity
- **Response**: Mixed activity from last 24 hours:
  - University registrations
  - Certificate issuances
  - Blacklist actions
- **Status**: ✅ **WORKING**

#### `GET /api/alerts/stream` (Server-Sent Events)
- **Purpose**: Real-time alerts and activity feed
- **Behavior**:
  - Connects admin to persistent SSE stream
  - Sends recent certs and alerts on connect
  - Periodic heartbeat every 30s
  - Broadcasts live events:
    - `certificate_issued`
    - `alert`
    - `university_created`
    - `university_blacklisted`
    - `university_unblacklisted`
- **Status**: ✅ **WORKING**

#### `GET /admin/health`
- **Purpose**: Health check endpoint
- **Response**: Database connection status
- **Status**: ✅ **WORKING**

#### `GET /admin/test-forgeries`
- **Purpose**: Test endpoint to create test forgery alert (for demo)
- **Status**: ⚠️ **DEVELOPMENT ONLY**

---

### 2.8 Page Routes

#### `GET /`
- **Redirect**: Redirects to `/login.html`

#### `GET /admin-dashboard.html` (Protected)
- **Auth**: Requires admin role
- **Serves**: Admin dashboard with statistics, alerts, university management

#### `GET /university-dashboard.html` (Protected)
- **Auth**: Requires university role
- **Serves**: University dashboard for certificate management

#### `GET /healthz`
- **Purpose**: Render health check
- **Response**: `{ "ok": true }`

---

## 3. DATABASE SCHEMA

### 3.1 Tables

#### `universities`
```sql
CREATE TABLE universities (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    provider_url TEXT NOT NULL,
    contract_address TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    public_address TEXT NOT NULL,
    force_password_change BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```
**Purpose**: Store institutional blockchain wallets and credentials  
**Key Columns**:
- `encrypted_private_key`: AES-256-GCM encrypted Ed25519 seed
- `public_address`: Ethereum wallet address
- `force_password_change`: Set on admin registration (first login)

---

#### `certificates`
```sql
CREATE TABLE certificates (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    title TEXT NOT NULL,
    student_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    hash1 TEXT UNIQUE NOT NULL,
    hash2 TEXT UNIQUE NOT NULL,
    vc_jwt TEXT NOT NULL,
    university_id INTEGER REFERENCES universities(id),
    tx_hash TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_certificates_hash2 ON certificates(hash2);
```
**Purpose**: Store issued certificates with blockchain anchors  
**Key Columns**:
- `hash1`: SHA256 of PDF **without** QR code
- `hash2`: SHA256 of final PDF **with** QR code
- `vc_jwt`: W3C VerifiableCredential (EdDSA signed) containing both hashes
- `tx_hash`: Blockchain transaction hash from `storeCredentialHash(hash2)`

---

#### `legacy_certificates`
```sql
CREATE TABLE legacy_certificates (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    title TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    issued_on DATE,
    university_id INTEGER REFERENCES universities(id),
    legacy_hash TEXT,
    hash_algo TEXT DEFAULT 'SHA256',
    canonical_version INT DEFAULT 1,
    did_signature TEXT,
    signed_at TIMESTAMPTZ,
    status TEXT DEFAULT 'imported',
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_legacy_hash ON legacy_certificates(legacy_hash);
```
**Purpose**: Store pre-blockchain certificates with retroactive signing  
**Key Columns**:
- `legacy_hash`: SHA256 of canonicalized row
- `did_signature`: JWS signature of `{ h: hash, t: datetime, v: version }`
- `status`: `imported` → `signed`
- `canonical_version`: For future signature format changes

---

#### `admins`
```sql
CREATE TABLE admins (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    active BOOLEAN NOT NULL DEFAULT TRUE
);
```
**Purpose**: Store admin user accounts  
**Seeded**: Default admin `superadmin / Admin@123` on first startup

---

#### `alerts`
```sql
CREATE TABLE alerts (
    id SERIAL PRIMARY KEY,
    type TEXT NOT NULL,
    details JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```
**Purpose**: Audit log for security events  
**Alert Types**:
- `not_found`: Certificate lookup failed (potential forgery attempt)
- `not_found_pdf`: PDF hash not in database
- `mismatch`: Hash mismatch detected (potential forgery)
- `revoked`: Revoked certificate accessed
- `university_blacklisted`: System action
- `university_unblacklisted`: System action

---

#### `university_blacklist`
```sql
CREATE TABLE university_blacklist (
    id SERIAL PRIMARY KEY,
    uni_id INTEGER NOT NULL REFERENCES universities(id) ON DELETE CASCADE,
    reason TEXT,
    blacklisted_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE UNIQUE INDEX idx_university_blacklist_uni_id ON university_blacklist(uni_id);
```
**Purpose**: Track blacklisted institutions  
**Behavior**: Certificates from blacklisted universities still verify but show caution

---

## 4. BLOCKCHAIN INTEGRATION

### 4.1 Smart Contract

**Contract Interface**:
```solidity
function storeCredentialHash(bytes32 _credentialId) external nonpayable
function isRevoked(bytes32 credentialId) external view returns (bool)
```

**Purpose**: 
- Anchor certificate hash on-chain for immutability
- Support credential revocation

**Storage**:
- Maps `credentialId` (hash2) to revocation status
- Transaction hash stored in `certificates.tx_hash`

---

### 4.2 Network Configuration

**Current Configuration**: Ethereum Sepolia (testnet)
- **Provider**: Alchemy (configured in `PROVIDER_URL`)
- **Contract Address**: Environment variable
- **Chain ID**: 11155111

**Supported Networks** (with explorers):
```javascript
{
  1: 'Ethereum Mainnet',
  11155111: 'Sepolia',
  17000: 'Holesky',
  137: 'Polygon',
  80002: 'Polygon Amoy',
  56: 'BNB Smart Chain',
  97: 'BNB Smart Chain Testnet',
  42161: 'Arbitrum One',
  421614: 'Arbitrum Sepolia',
  10: 'Optimism',
  11155420: 'Optimism Sepolia',
  8453: 'Base',
  84532: 'Base Sepolia'
}
```

---

### 4.3 Transaction Flow

**On Certificate Issue**:
1. Generate certificate PDF with hashes embedded
2. Create VC JWT with both hashes signed by issuer DID
3. Call `contract.storeCredentialHash(hash2)` with university wallet
4. Wait for transaction receipt
5. Extract `tx.hash` and store in database
6. Build explorer URL: `https://sepolia.etherscan.io/tx/{tx_hash}`

**On Verification**:
1. Lookup certificate by hash
2. Call `contract.isRevoked(hash2)` to check status
3. Verify VC signature using issuer DID
4. Compare VC hashes with database
5. Return validation status

---

### 4.4 Wallet Management

**University Wallets**:
- Generated on registration (random via `ethers.Wallet.createRandom()`)
- Private key encrypted with AES-256-GCM
- Stored in `universities.encrypted_private_key`
- Decrypted on demand using `KEY_ENCRYPTION_KEY`

**Default Wallet**:
- Set via `SERVER_WALLET_PRIVATE_KEY` in `.env`
- Used for issuer DID setup and signature

**Balance Checks**:
- `/universities/me/balance` endpoint shows wallet balance
- Requires gas for transactions
- Sepolia faucets available for testing

---

## 5. DID / VERIFIABLE CREDENTIALS (VC) IMPLEMENTATION

### 5.1 DID Setup

**DID Method**: `did:key` (Ed25519-based)

**Issuer DID Creation**:
```javascript
const seed = ethers.getBytes(privateKey).slice(0, 32); // Ed25519 seed
const provider = new Ed25519Provider(seed);
const did = new DID({ provider, resolver: new Resolver(...keyDidResolver()) });
await did.authenticate();
```

**DID Format**: `did:key:z6MkhaXgBZDvotzL8L5VoYaAKZpF1L7fttUm5KQBWh4xGBPf` (example)

---

### 5.2 VC Payload Structure

**Standard VC Payload**:
```json
{
  "@context": [
    "https://www.w3.org/2018/credentials/v1"
  ],
  "type": [
    "VerifiableCredential",
    "AcademicCertificate"
  ],
  "issuer": {
    "id": "did:key:z6Mk..."
  },
  "issuanceDate": "2025-03-15T10:30:00Z",
  "credentialSubject": {
    "id": "urn:prn:12345",
    "name": "Student Name",
    "title": "Bachelor of Technology",
    "subject_id": "CS101",
    "hash1": "0x...",
    "hash2": "0x..."
  }
}
```

**Key Fields**:
- `hash1`: PDF hash without QR (for reference)
- `hash2`: PDF hash with QR (for blockchain anchoring)
- `id` under `credentialSubject`: Uses `urn:prn:{student_id}` scheme

---

### 5.3 VC Signing & Verification

**Signing**:
```javascript
const issuerObj = {
  did: issuerDid.id,
  signer: EdDSASigner(seed),
  alg: 'EdDSA'
};
const vcJwt = await createVerifiableCredentialJwt(vcPayload, issuerObj);
```

**Result**: JWT with EdDSA signature (JWS format)

**Verification**:
```javascript
const resolver = new Resolver({ ...keyDidResolver() });
const verified = await verifyCredential(vcJwt, resolver);
// Returns: { verifiableCredential: { credentialSubject, ... } }
```

---

### 5.4 VC Storage & Retrieval

**Storage**: Entire JWT stored as string in `certificates.vc_jwt`

**Retrieval**:
- On verification endpoint, JWT extracted from database
- Signature verified using issuer's public DID
- Credential subject extracted and compared with database values

**Consistency Checks**:
- `vcHash1MatchesDB`: VC's `hash1` equals database `hash1`
- `vcHash2MatchesDB`: VC's `hash2` equals database `hash2`
- Both must match for "authentic and consistent" status

---

## 6. OCR & LEGACY CERTIFICATE FEATURES

### 6.1 Modern PDF Upload Verification

**Flow**:
1. User uploads PDF
2. Compute `hash2` of uploaded PDF
3. Try direct hash lookup
4. If no match, extract text via OCR.Space API

**OCR Extraction**:
```javascript
const fields = {
  prn: /PRN[:\s]*([A-Za-z0-9\-\/]+)/i,
  name: /certify that\s+([A-Z][A-Za-z .']{2,80})\has successfully/i,
  title: /Certificate in\s+([A-Z][A-Za-z0-9 &,'().\/-]{2,80})/i,
  subject_id: /Subject ID[:\s]*([A-Za-z0-9\-]+)/i
}
```

**Matching Queries**:
1. `student_id + subject_id`
2. `student_id + title`
3. `name + title`

**Verification Tiers**:
- **Blockchain + OCR verified**: Hash match + blockchain valid + OCR confirmed
- **Blockchain verified**: Hash match + blockchain valid
- **OCR matched only**: No blockchain record; OCR fields match legacy DB
- **Hash mismatch (re-scanned copy)**: Hash differs but OCR confirms identity
- **Revoked**: Blockchain flag set
- **Verification failed**: No matching records

---

### 6.2 Legacy Certificate System

**Import Process**:
1. Upload CSV: `name, title, subject_id, issued_on`
2. Parse and validate date formats (ISO, DD-MM-YYYY, DD/MM/YYYY)
3. Insert into `legacy_certificates` table

**Legacy Hash Canonicalization**:
```
name:{name}
title:{title}
subject_id:{subject_id}
issued_on:{issued_on ISO date}
university_id:{id}
```

SHA256 hash of above → `legacy_hash`

**Signing**:
```javascript
{
  "h": "legacy_hash",
  "t": "2025-03-15T10:30:00Z",
  "v": 1
}
```
Signed with university DID → stored as JWS

**Legacy Verification Tiers**:
- **DB only**: No hash computed
- **Hashed**: Hash matches canonical form
- **Signed**: Hash matches + EdDSA signature valid
- **Compromised**: Hash mismatch indicates tampering

---

## 7. FILE UPLOAD & PDF GENERATION

### 7.1 PDF Generation Process

**Two-Pass Approach**:

**Pass 1 (Pre-QR)**:
1. Create blank PDF document
2. Add certificate content:
   - University name (title)
   - "CERTIFICATE OF COMPLETION"
   - Student name
   - Course title
   - Student details table
   - Signature lines
3. Save → compute SHA256 → `hash1`

**Pass 2 (With QR)**:
1. Load pre-QR PDF buffer
2. Generate QR code URL: `/certificate-details.html?hash={hash1}`
3. Embed QR image in lower left
4. Add "Blockchain Verification" info text
5. Save → compute SHA256 → `hash2`

**Certificate Content**:
```
University Name (centered, 28pt bold)
CERTIFICATE OF COMPLETION (16pt)
This is to certify that
[Student Name] (24pt bold)
has successfully completed the requirements for
[Degree Type] in
[Course Name]

Details Table (left-aligned):
PRN: [student_id]
Name: [student_name]
Title: [course_name]
Subject ID: [subject_id]

Signature Area:
[Line] Authorized Signature    [Line] Date
[University Name]              [issue_date]

QR Code with Info Text
```

---

### 7.2 Bulk Certificate Generation

**Process**:
1. Parse CSV/XLSX file (required columns: `prn_number, name, title, subject_id`)
2. For each row, generate certificate PDF
3. Create VC JWT and store on blockchain
4. Add PDF to ZIP archive
5. Generate `summary.json` and `summary.csv`
6. Return ZIP for download

**Summary Format**:
```json
{
  "index": 0,
  "prn_number": "12345",
  "name": "Student Name",
  "title": "Course Title",
  "subject_id": "CS101",
  "hash1": "0x...",
  "hash2": "0x...",
  "txHash": "0x...",
  "status": "ok|error",
  "error": "error message if status=error",
  "blockchainError": "blockchain-specific error",
  "dbError": "database-specific error"
}
```

---

### 7.3 File Upload Handling

**Upload Method**: Multer (in-memory storage)

**Endpoints Using Upload**:
- `POST /issue`: Single certificate with optional base PDF
- `POST /issue/bulk`: CSV/XLSX for bulk issuance
- `POST /issue/bulk/preview`: Preview without processing
- `POST /legacy/preview`: Preview legacy CSV
- `POST /legacy/deploy`: Deploy legacy certificates
- `POST /verify`: PDF file verification

**Size Limits**:
- `/verify`: Max 950KB

**File Types**:
- `.csv`: Parsed with `csv-parse`
- `.xlsx` / `.xls`: Parsed with `xlsx` library
- `.pdf`: Handled by `pdf-lib`, `pdf-parse`, OCR API

---

## 8. AUTHENTICATION & AUTHORIZATION

### 8.1 JWT-Based Authentication

**Token Payload**:
```javascript
{
  "role": "admin" | "university",
  "adminId": number,              // if admin
  "universityId": number,         // if university
  "iat": timestamp,
  "exp": timestamp + 86400000     // 1 day
}
```

**Secret**: `JWT_SECRET` environment variable (base64 encoded)

**Token Lifetime**: 24 hours

---

### 8.2 Token Delivery Methods

**Methods** (in priority order):
1. **Authorization Header**: `Authorization: Bearer {token}`
2. **Query Parameter**: `?token={token}`
3. **Cookie**: `auth_token={token}` (httpOnly, SameSite=Strict)

**Cookie Attributes**:
- `HttpOnly`: Prevent JavaScript access
- `SameSite=Strict`: Prevent CSRF attacks
- `Secure`: HTTPS only in production
- `Max-Age`: 86400 (24 hours)

---

### 8.3 Role-Based Access Control

**Roles**:
- **admin**: System administrator
  - Register universities
  - View global statistics
  - Blacklist/unblacklist institutions
  - Access admin dashboard

- **university**: Institution user
  - Issue own certificates
  - View wallet balance
  - Manage legacy certificates
  - Access university dashboard

---

### 8.4 Protected Routes (HTML Pages)

**Page-Level Auth**: Separate `pageAuth(role)` middleware
- Redirects to login instead of JSON 401 for HTML pages
- Checks cookie or header token
- Validates role match

**Protected Pages**:
- `/admin-dashboard.html`: Admin role required
- `/university-dashboard.html`: University role required

---

## 9. ADMIN FEATURES

### 9.1 Dashboard

**Real-Time Alerts (SSE Stream)**:
- Connected admin browsers receive live updates
- Certificate issuance notifications
- Forgery detection alerts
- Blacklist events

**Statistics Displayed**:
- Total universities
- Total certificates
- Blacklisted count
- Daily certificates issued
- Weekly growth rate
- Top performing institution
- Alert breakdown:
  - Not found attempts
  - Forgeries detected (hash mismatch)
  - Revoked certificates
  - Today's alerts
- Success rate (percentage of valid verifications)

---

### 9.2 University Management

**Registration**:
- Direct admin registration via `/admin/universities/register`
- Generates wallet, temp password, sends credentials
- Sets `force_password_change = TRUE`

**Listing**:
- View all universities with stats
- Shows blacklist status, certificate count, creation date
- Certificate count aggregated from `certificates` table

**Blacklisting**:
- Mark institution as untrusted
- Certificates still verify but flagged
- Records reason and timestamp
- Broadcasts to connected dashboards
- Creates `university_blacklisted` alert

**Unblacklisting**:
- Reverse blacklist action
- Creates `university_unblacklisted` alert

---

### 9.3 Alert System

**Alert Recording**: 
```javascript
recordAlert(type, details) {
  // Logs to database
  // Broadcasts to SSE connections
  // Builds message for display
}
```

**Alert Types**:
| Type | Trigger | Severity |
|------|---------|----------|
| `not_found` | Hash lookup fails | Medium |
| `not_found_pdf` | Uploaded PDF hash not found | Medium |
| `mismatch` | Hash inconsistency detected | **High** |
| `revoked` | Revoked cert accessed | **High** |
| `university_blacklisted` | Admin action | Info |
| `university_unblacklisted` | Admin action | Info |

---

## 10. UNIVERSITY DASHBOARD FEATURES

### 10.1 Certificate Issuance

**Single Issue (`POST /issue`)**:
- Manual entry: Name, PRN, Title, Subject ID
- Generates PDF with QR code
- Stores on blockchain
- Returns downloadable PDF + VC JWT

**Bulk Issue (`POST /issue/bulk`)**:
- CSV/XLSX upload
- Batch processing in background
- Returns ZIP with all certificates + summary

**Password Management**:
- Force change on first login
- Minimum 8 characters

---

### 10.2 Wallet Management

**Balance Check**:
- View current wallet balance
- See network info (chain ID, name)
- Calculate transaction costs

**Blockchain Context**:
- Provider URL
- Contract address
- Recent certificates with hashes

---

### 10.3 Legacy Certificate Import

**Workflow**:
1. Create CSV file: `name, title, subject_id, issued_on`
2. Preview via `/legacy/preview`
3. Deploy via `/legacy/deploy`
4. Optional: Backfill hashes and signatures

**Date Formats Supported**:
- ISO 8601: `YYYY-MM-DD`
- European: `DD-MM-YYYY`
- US/Delimited: `DD/MM/YYYY`, `DD.MM.YYYY`

---

## 11. FRONTEND PAGES & PURPOSES

### 11.1 Public Pages (in `/public`)

#### `index.html`
**Purpose**: Landing page for VeriCert portal  
**Content**: 
- Government branding (Jharkhand DeptJharkhand)
- Call-to-action buttons
- Information about certificate verification
- Links to verify, login, and register

#### `login.html`
**Purpose**: Unified login page for admin and university users  
**Features**:
- Role toggle (Admin / University)
- Form validation
- Cookie-based session persistence
- Redirect to appropriate dashboard

#### `verify.html`
**Purpose**: Public certificate verification portal  
**Features**:
- Drag-and-drop PDF upload
- File size validation (950KB max)
- Real-time verification processing
- Results display with verification tier
- Legacy certificate fallback matching
- Links to detailed certificate page

#### `certificate-details.html`
**Purpose**: Detailed certificate verification report  
**Access**: Via `/certificate-details.html?hash={hash1}&legacyId={id}`  
**Features**:
- Modern (blockchain) certificate details
- Legacy certificate details
- Verification status and tier
- Blockchain explorer links
- VC JWT inspection
- QR code display
- Hash comparison

#### `legacy.html`
**Purpose**: Legacy certificate import interface (for universities)  
**Features**:
- CSV template download
- File preview before import
- Date format validation
- Import confirmation
- Success/error messaging

#### `university-change-password.html`
**Purpose**: Force password change on first login  
**Features**:
- Password strength validation
- Confirm password field
- Clear instructions

#### `admin-register-university.html`
**Purpose**: Admin registration interface for new universities  
**Features**:
- University name and email form
- Generates wallet and temp credentials
- Display credentials for sharing

---

### 11.2 Protected Pages (in `/protected`)

#### `admin-dashboard.html`
**Purpose**: System administrator dashboard  
**Access**: Requires admin JWT  
**Features**:
- Real-time statistics widget
- Alert stream (SSE connected)
- University management UI
  - Create new university
  - View all institutions
  - Blacklist/unblacklist
- Alert history
- Activity feed
- System health check

#### `university-dashboard.html`
**Purpose**: Institution administrator interface  
**Access**: Requires university JWT  
**Features**:
- Certificate issuance forms
  - Single issue
  - Bulk issue from file
- Legacy certificate management
  - CSV import
  - Hash backfill
- Wallet status
  - Balance display
  - Network info
  - Recent certificates
- Account management
  - Password change
  - Logout

---

## CURRENT STATUS: FEATURES MATRIX

### ✅ IMPLEMENTED & WORKING

| Feature | Status | Notes |
|---------|--------|-------|
| **Authentication** | ✅ | JWT + cookie-based SSO for admin/university |
| **University Registration** | ✅ | Wallet generation, encryption, temporary credentials |
| **Single Certificate Issue** | ✅ | PDF generation with dual hashes and QR code |
| **Bulk Certificate Issue** | ✅ | CSV/XLSX upload, ZIP download with summary |
| **Blockchain Anchoring** | ✅ | Sepolia testnet, hash storage, explorer links |
| **VC JWT Signing** | ✅ | EdDSA signatures with university DID |
| **Hash-Based Verification** | ✅ | `GET /verify/:hash` with consistency checks |
| **PDF Upload Verification** | ✅ | OCR extraction + fuzzy matching + blockchain check |
| **Legacy Import** | ✅ | CSV import with date normalization |
| **Legacy Hashing & Signing** | ✅ | SHA256 + EdDSA signature backfill |
| **Legacy Verification** | ✅ | Tier-based validation (DB/Hashed/Signed) |
| **Admin Dashboard** | ✅ | Real-time stats, alert stream, university mgmt |
| **Alert Recording** | ✅ | Forgery, revocation, blacklist tracking |
| **University Blacklist** | ✅ | Blacklist/unblacklist with audit trail |
| **Password Management** | ✅ | Bcrypt hashing, force change on first login |
| **Wallet Balance Check** | ✅ | Real-time balance in ETH/WEI |
| **SSE Real-Time Alerts** | ✅ | Admin dashboard connected via SSE stream |
| **OCR Text Extract** | ✅ | Uses OCR.Space API for PDF text extraction |
| **File Encryption** | ✅ | AES-256-GCM for private key storage |

---

### ⚠️ IN PROGRESS / NEEDS REFINEMENT

| Feature | Status | Notes |
|---------|--------|-------|
| **Network Flexibility** | ⚠️ | Hardcoded Sepolia; needs per-university chain config |
| **Revocation Flow** | ⚠️ | `/verify` checks blockchain but no endpoint to revoke |
| **Bulk Job Async** | ⚠️ | In-memory job tracking; lost on restart |
| **Legacy Date Handling** | ⚠️ | Date parser may not handle all formats gracefully |
| **OCR Accuracy** | ⚠️ | OCR.Space API quality varies; regex extraction brittle |
| **Error Recovery** | ⚠️ | Bulk jobs don't retry failed blockchain writes |

---

### ❌ NOT IMPLEMENTED / BLOCKED

| Feature | Status | Notes |
|---------|--------|-------|
| **Certificate Revocation** | ❌ | Smart contract has `isRevoked` but no endpoint to call it |
| **Multi-Chain Support** | ❌ | Can request per-chain but UI/admin default to global config |
| **Credential Suspension** | ❌ | Can mark as revoked but no time-limited suspension |
| **Audit Trail Export** | ❌ | Alerts logged but no export/report generation |
| **Role-Based Admin Functions** | ❌ | All authenticated admins have same permissions |
| **Rate Limiting** | ❌ | No throttling on verify/issue endpoints |
| **API Key Management** | ❌ | OCR API key in `.env`; no rotation or revocation |
| **GDPR Data Deletion** | ❌ | No mechanism to delete student records |

---

## 12. DEPENDENCIES & PREREQUISITES

### 12.1 Environment Variables Required

```bash
# Blockchain
PROVIDER_URL=https://eth-sepolia.g.alchemy.com/v2/YOUR_KEY
CONTRACT_ADDRESS=0x228FD8189880F8b32E517F28703A6269477f8d8a
SERVER_WALLET_PRIVATE_KEY=1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727

# Database
NEONDB_URL=postgresql://user:pass@host/db?sslmode=require

# Security
JWT_SECRET=your_secret_key_base64
KEY_ENCRYPTION_KEY=your_encryption_key

# OCR
OCRSPACE_API_KEY=K85699233388957

# Optional
PORT=3001 (default)
NODE_ENV=production|development
PUBLIC_BASE_URL=https://domain.com (for QR code URLs)
```

### 12.2 External Services

| Service | Purpose | Required | Link |
|---------|---------|----------|------|
| **Alchemy (JSON-RPC)** | Ethereum provider | ✅ Yes | https://alchemy.com |
| **OCR.Space** | PDF text extraction | ✅ Yes | https://ocr.space |
| **NeonDB** | PostgreSQL hosting | ✅ Yes | https://neon.tech |
| **Etherscan** | Explorer links | ❌ Optional (for UX) | https://etherscan.io |

### 12.3 Smart Contract

**Deployment Requirements**:
- Must be deployed on configured blockchain (e.g., Sepolia)
- Requires ABI with:
  ```solidity
  function storeCredentialHash(bytes32 _credentialId) external nonpayable
  function isRevoked(bytes32 credentialId) external view returns (bool)
  ```
- Address must match `CONTRACT_ADDRESS` environment variable

**Gas Requirements**:
- Each `storeCredentialHash` call costs ~50k-100k gas
- Bulk issuance requires sufficient wallet balance

---

## 13. DATA FLOW FOR MAIN OPERATIONS

### 13.1 Certificate Issue Flow

```
POST /issue (university authenticated)
    ↓
[1] Validate input (name, title, subject_id, prn_number)
    ↓
[2] Generate certificate PDF (pre-QR) → SHA256 → hash1
    ↓
[3] Generate certificate PDF (with QR of hash1) → SHA256 → hash2
    ↓
[4] Create VC payload with hash1 & hash2
    ↓
[5] Sign VC with university's EdDSA DID → JWT
    ↓
[6] Store hash2 on blockchain via smart contract
    ├─ Call contract.storeCredentialHash(hash2)
    ├─ Wait for receipt
    └─ Extract tx.hash
    ↓
[7] Save to NeonDB:
    ├─ certificates.insert(name, title, prn, subject_id, hash1, hash2, vc_jwt, tx_hash)
    ├─ Record certificate_issued alert
    └─ Broadcast to SSE admin connections
    ↓
[8] Return JSON or deliver PDF download
    └─ Include all hashes, VC JWT, tx hash, explorer URL
```

---

### 13.2 Certificate Verification Flow

**Via Hash Lookup** (`GET /verify/:hash`):
```
GET /verify/0x...
    ↓
[1] Search certificates WHERE hash1 = ? OR hash2 = ?
    ↓
[2] If found: Extract vc_jwt from DB record
    ↓
[3] Verify VC JWT signature using issuer DID
    ├─ Resolve issuer DID
    ├─ Verify EdDSA signature
    └─ Extract credentialSubject
    ↓
[4] Compare hashes:
    ├─ vcHash1 vs dbHash1
    ├─ vcHash2 vs dbHash2
    └─ Determine consistency
    ↓
[5] Check blockchain revocation status
    ├─ Connect to provider
    ├─ Call contract.isRevoked(hash2)
    └─ Record alert if revoked/mismatch
    ↓
[6] Determine verification tier
    ├─ Authentic & Consistent (✅ both hashes match, not revoked)
    ├─ Inconsistent (⚠️ hashes mismatch)
    ├─ Revoked (❌ blockchain flag set)
    └─ Not Found (❌ alert recorded)
    ↓
[7] Return JSON with full details + explorer link
```

**Via PDF Upload** (`POST /verify`):
```
POST /verify (form: pdf_file)
    ↓
[1] Compute hash2 of uploaded PDF
    ↓
[2] Try Modern Path:
    ├─ Direct hash lookup
    └─ If not found: Extract text via OCR
    ↓
[3] OCR Matching:
    ├─ Extract: name, prn, title, subject_id (regex)
    ├─ Fuzzy query certificates by fields
    └─ Set matchedBy = 'ocr-fields'
    ↓
[4] Verify VC & check blockchain (if modern match found)
    ↓
[5] Determine verification tier:
    ├─ "Blockchain + OCR verified"
    ├─ "Blockchain verified (OCR not conclusive)"
    ├─ "OCR matched text only"
    ├─ "Hash mismatch (likely re-scan)"
    └─ "Verification failed"
    ↓
[6] If modern fails, try Legacy Path:
    ├─ Parse PDF text with pdf-parse
    ├─ Score matching legacy_certificates
    ├─ Min score threshold: 0.6
    └─ Return ranked candidates
    ↓
[7] Return multi-mode response with redirects
    └─ Auto-redirect if high confidence match
```

---

### 13.3 Bulk Certificate Issue Flow

```
POST /issue/bulk (form: csv_file)
    ↓
[1] Parse CSV/XLSX → Array of rows
    ├─ Validate headers: prn_number, name, title, subject_id
    └─ Skip empty rows
    ↓
[2] For each row (in sequence):
    ├─ Generate pre-QR PDF → hash1
    ├─ Generate with-QR PDF → hash2
    ├─ Create VC JWT
    ├─ Store hash2 on blockchain
    ├─ Insert to DB
    ├─ Add PDF to ZIP
    └─ Collect summary entry
    ↓
[3] Build output ZIP:
    ├─ certificate-{prn}.pdf (for each row)
    ├─ summary.json (full details)
    └─ summary.csv (tabular)
    ↓
[4] Stream ZIP to client as attachment
    └─ Content-Disposition: attachment; filename=certificates-{ts}.zip
```

---

### 13.4 Legacy Certificate Backfill Flow

```
POST /legacy/backfill (university authenticated)
    ↓
[1] Query legacy_certificates WHERE legacy_hash IS NULL
    ↓
[2] For each unsigned certificate:
    ├─ Canonicalize row:
    │  ├─ Extract: name, title, subject_id, issued_on, university_id
    │  └─ Build canonical JSON string
    ├─ SHA256 hash of canonical → legacy_hash
    ├─ Create JWS payload: { h: hash, t: now, v: 1 }
    ├─ Sign with university DID → did_signature
    └─ Update certificates table
    ↓
[3] Set status to 'signed' and signed_at timestamp
    ↓
[4] Return processed count
```

---

## 14. KNOWN ISSUES & WARNINGS

### 14.1 Critical Issues

1. **No Certificate Revocation Endpoint**
   - Smart contract supports `isRevoked(hash2)` but no admin endpoint to set it
   - Can only verify revoked status, not revoke
   - **Impact**: Universities can't revoke fraudulent/duplicate certificates
   - **Fix**: Implement `POST /admin/certificates/:hash2/revoke`

2. **Hardcoded Sepolia Network**
   - Default chain is Sepolia; multi-chain support incomplete
   - Universities can specify custom provider but gets complex
   - **Impact**: Cannot use mainnet or other chains in production
   - **Fix**: Implement per-university chain selection in UI/admin

3. **Private Key Encryption Key Exposure**
   - `KEY_ENCRYPTION_KEY` in `.env` is single point of failure
   - If leaked, all private keys can be decrypted
   - **Impact**: Compromises university wallets
   - **Fix**: Use Azure Key Vault or similar secret management

4. **Bulk Job Data Loss on Restart**
   - Async jobs stored in-memory (`Map<jobId, job>`)
   - Progress lost if server restarts
   - **Impact**: Users can't resume or check status of interrupted jobs
   - **Fix**: Persist jobs to database

---

### 14.2 High-Priority Issues

1. **OCR Extraction Brittle**
   - Uses simple regex patterns to extract fields
   - Failure rate high for non-standard PDFs
   - **Impact**: Verification fails for legitimate certificates
   - **Mitigation**: Fallback to manual database search; warn user

2. **No Rate Limiting**
   - Endpoints not throttled
   - DOS attacks possible on `/verify` and `/issue`
   - **Fix**: Implement rate limiting (express-rate-limit)

3. **Sequence Sync Issues**
   - Database sequences can get out of sync
   - Causes "duplicate key" errors on inserts
   - **Workaround**: Self-healing code in blacklist endpoint
   - **Fix**: Monitor sequences, auto-resync on startup

4. **Legacy Date Parsing Edge Cases**
   - Date parser assumes specific formats
   - ISO format `YYYY-MM-DD` strict; timezone issues possible
   - **Impact**: Import failures for edge cases
   - **Fix**: Better date validation and error messages

---

### 14.3 Medium-Priority Issues

1. **No Audit Trail Export**
   - Alerts logged to DB but not exportable
   - Admins can't generate compliance reports
   - **Fix**: Add `/admin/alerts/export?format=csv|json`

2. **Uniform Admin Permissions**
   - All authenticated admins have identical permissions
   - No role hierarchy (superadmin vs operator)
   - **Fix**: Implement role column in admins table

3. **OCR API Key in Plaintext**
   - `OCRSPACE_API_KEY` in `.env` could be exposed
   - No rotation mechanism
   - **Fix**: Integrate with secret manager

4. **No GDPR Data Deletion**
   - Student names/PRNs stored permanently
   - No mechanism to purge old records
   - **Fix**: Implement `/admin/data/purge?before=date`

5. **Certificate Verification Redirect Logic Complex**
   - Multiple modes (modern, legacy, ocr) with custom redirect logic
   - Difficult to test and debug
   - **Fix**: Simplify response structure, unify redirect logic

---

### 14.4 Low-Priority Issues

1. **Browser Storage of JWT**
   - Frontend may store token in localStorage (less secure)
   - Preference should be httpOnly cookie only
   - **Fix**: Remove localStorage usage; use cookies exclusively

2. **No Backup/Disaster Recovery**
   - Single NeonDB instance; no read replicas
   - Data loss if database compromised
   - **Fix**: Enable NeonDB WAL, backup snapshots

3. **Cold Start Performance**
   - Schema creation on first startup slow
   - Seeding default admin every restart
   - **Fix**: Optimize schema creation, cached bootstrap

4. **Limited Legacy Certificate Scoring**
   - Fuzzy matching uses simple string equality
   - Doesn't handle typos, abbreviations
   - **Fix**: Implement Levenshtein distance or Jaro-Winkler

5. **No Certificate Templating**
   - PDF generation hardcoded to specific layout
   - Difficult for customization per university
   - **Future**: Implement template system

---

## 15. RECOMMENDATIONS

### 15.1 Short Term (Next Sprint)

1. **Implement Certificate Revocation**
   - Add `POST /admin/certificates/:id/revoke` endpoint
   - Call smart contract setRevoked() method
   - Record `revoked` alert
   - **Effort**: 2-3 hours

2. **Add Rate Limiting**
   - Use `express-rate-limit` middleware
   - 10 requests/min per IP on `/verify`
   - 5 requests/hour per university on `/issue`
   - **Effort**: 1 hour

3. **Fix Sequence Resync**
   - Run resync query at startup for all sequences
   - Remove self-healing code (no longer needed)
   - **Effort**: 30 minutes

4. **Improve Error Messages**
   - Clearer feedback on OCR/date parsing failures
   - Guide users to correct format
   - **Effort**: 1 hour

---

### 15.2 Medium Term (Next Quarter)

1. **Persistent Job Tracking**
   - Add `bulk_jobs` table to NeonDB
   - Persist job status, progress, results
   - Queryable after restart
   - **Effort**: 4 hours

2. **Multi-Chain Support UI**
   - Dashboard UI for per-university chain selection
   - Migrate from global to per-university config
   - Test on 2-3 chains
   - **Effort**: 8 hours

3. **GDPR Compliance**
   - Implement data deletion with retention period
   - Anonymization of student records option
   - Audit log exports
   - **Effort**: 6 hours

4. **Secret Management**
   - Migrate secrets to Azure Key Vault
   - Remove plaintext keys from `.env`
   - Implement key rotation
   - **Effort**: 4 hours

---

### 15.3 Long Term (Next Release)

1. **Advanced Certificate Management**
   - Suspend vs revoke distinction
   - Time-limited credentials
   - Credential schemas for different degree types
   - **Effort**: 16 hours

2. **Enhanced OCR & Matching**
   - Implement fuzzy string matching (Levenshtein)
   - Machine learning-based field extraction
   - Handle scanned/degraded PDFs better
   - **Effort**: 12 hours

3. **Admin Role Hierarchy**
   - Multiple admin roles with permissions
   - Audit trail of admin actions
   - Suspicious activity detection
   - **Effort**: 8 hours

4. **University Portal Enhancements**
   - Batch certificate status dashboard
   - Certificate template customization
   - Analytics (issue rate, verification history)
   - **Effort**: 12 hours

---

## 16. SECURITY POSTURE SUMMARY

### Strengths ✅
- ED25519 cryptographic signatures on all credentials
- Blockchain immutability for certificate anchors
- AES-256-GCM encryption for private keys
- HTTPS-enforced cookies (production)
- JWT expiration (24 hours)
- Password hashing (bcrypt)
- SQL injection prevention (parameterized queries)
- CORS and helmet security headers

### Weaknesses ⚠️
- No rate limiting (DOS vectors)
- No API authentication for external integrations
- Hardcoded private key in `.env`
- No IP whitelisting
- No audit logging of admin actions
- OCR API exposed to potential abuse
- No certificate revocation endpoint
- No 2FA for admin accounts

### Recommendations
1. Implement rate limiting immediately
2. Move to secret management service (Azure KV)
3. Add IP whitelisting for admin endpoints
4. Implement audit logging
5. Consider 2FA for admin portal
6. Add certificate revocation flow

---

## 17. GLOSSARY

| Term | Definition |
|------|-----------|
| **hash1** | SHA256 of certificate PDF **without** QR code |
| **hash2** | SHA256 of certificate PDF **with** embedded QR code (blockchain-anchored) |
| **VC JWT** | W3C VerifiableCredential signed as JWT (EdDSA) |
| **DID** | Decentralized Identifier (format: `did:key:z6Mk...`) |
| **EdDSA** | Edwards-curve Digital Signature Algorithm (Ed25519) |
| **Sepolia** | Ethereum testnet (chain ID 11155111) |
| **tx_hash** | Blockchain transaction hash from `storeCredentialHash` call |
| **legacy_hash** | SHA256 of canonicalized legacy certificate row |
| **JWS** | JSON Web Signature (signed JWT format) |
| **SSE** | Server-Sent Events (real-time push to admin dashboard) |
| **NeonDB** | Managed PostgreSQL database service |
| **OCR.Space** | Free OCR API for PDF text extraction |

---

## APPENDIX: Quick Reference

### Common Queries

**Find verify failures from yesterday**:
```sql
SELECT * FROM alerts 
WHERE type IN ('not_found', 'mismatch') 
AND created_at > NOW() - INTERVAL '1 day'
ORDER BY created_at DESC;
```

**Universities by certificate count**:
```sql
SELECT u.name, COUNT(c.id) as cert_count, u.public_address
FROM universities u
LEFT JOIN certificates c ON c.university_id = u.id
GROUP BY u.id, u.name, u.public_address
ORDER BY cert_count DESC;
```

**Blacklisted vs active certificates**:
```sql
SELECT u.name, 
       COUNT(c.id) as total_certs,
       SUM(CASE WHEN ub.uni_id IS NULL THEN 1 ELSE 0 END) as active,
       SUM(CASE WHEN ub.uni_id IS NOT NULL THEN 1 ELSE 0 END) as from_blacklisted
FROM universities u
LEFT JOIN certificates c ON c.university_id = u.id
LEFT JOIN university_blacklist ub ON ub.uni_id = u.id
GROUP BY u.id, u.name;
```

### Test Endpoints

```bash
# Verify by hash
curl https://domain.com/verify/0x123abc...

# Upload PDF for verification
curl -X POST -F "pdf_file=@cert.pdf" https://domain.com/verify

# Check admin stats
curl -H "Authorization: Bearer TOKEN" https://domain.com/admin/stats

# Get recent alerts
curl -H "Authorization: Bearer TOKEN" https://domain.com/admin/alerts?limit=10
```

---

**Document Generated**: March 15, 2025  
**Analyzed Version**: Node.js with Express, NeonDB, Ethereum Sepolia  
**Last Updated**: 2025-03-15
