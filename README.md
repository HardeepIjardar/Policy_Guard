# PolicyGuard

**Backend policy enforcement service with JWT authentication, role-based access control, rate limiting, and schema-first request validation.**

## Description

PolicyGuard is a backend service that enforces authentication, role-based access control, rate limiting, and schema-based request validation for API-driven applications, with explicit rejection and audit logging.

## Tech Stack

- **Runtime**: Node.js
- **Framework**: Express.js
- **Language**: JavaScript
- **Database**: MongoDB
- **Auth**: JWT (jsonwebtoken)
- **Validation**: Zod
- **Rate Limiting**: Custom middleware
- **Logging**: File/DB-based audit logs

## Architecture

PolicyGuard operates as middleware that sits in front of APIs:

1. Request comes in
2. Validate request schema
3. Authenticate user
4. Check role and policy
5. Check rate limits
6. Allow or reject
7. Log the decision

**Default behavior: deny.**

## Folder Structure

```
policyguard/
 ├── src/
 │   ├── app.js          # Express app configuration
 │   ├── server.js       # Server entry point
 │   ├── routes/         # Route definitions
 │   ├── controllers/    # Request handlers
 │   ├── middlewares/    # Auth, validation, rate limiting
 │   ├── models/         # MongoDB models
 │   ├── policies/       # RBAC policies
 │   ├── validators/     # Zod schemas
 │   └── logs/           # Audit logs
 ├── package.json
 ├── .gitignore
 ├── .env.example
 └── README.md
```

## Setup Instructions

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and update the values:

```bash
cp .env.example .env
```

Edit `.env`:
```
PORT=3000
MONGODB_URI=mongodb://localhost:27017/policyguard
JWT_SECRET=your-secret-key-change-in-production
JWT_EXPIRATION=1h
```

### 3. Start the Server

**Development mode** (with auto-reload):
```bash
npm run dev
```

**Production mode**:
```bash
npm start
```

### 4. Test Health Endpoint

```bash
curl http://localhost:3000/health
```

Expected response:
```json
{"status":"ok"}
```

## Current Phase

**Phase 1: Project Setup** ✅ (In Progress)
- [x] Initialize Node.js project
- [x] Create folder structure
- [x] Basic Express server
- [ ] Testing and verification

**Next**: Phase 2 - Authentication System

## Features (Planned)

1. **Authentication System**: User registration, login, JWT tokens
2. **Role-Based Access Control**: User roles with explicit permissions
3. **Rate Limiting**: Per-user/IP request throttling
4. **Request Validation**: Schema-first validation with Zod
5. **Audit Logging**: Track all rejections and security events

## Design Principles

- **Default deny**: Nothing is allowed unless explicitly permitted
- **Explicit rejections**: Clear error messages for all failures
- **Audit everything**: Log all security decisions
- **Schema-first**: Validate all input before processing
- **No silent fallbacks**: Failures are hard failures

---

Built to prove backend maturity: authentication, authorization, abuse prevention, and policy enforcement.
