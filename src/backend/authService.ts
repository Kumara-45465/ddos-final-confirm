import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { resolveRuntimeDataDir } from './envConfig.ts';
import {
  AdminUser,
  AdminSession,
  AuthAuditLog,
  AuthStatusResponse,
  EmployeeAccount,
  EmployeeActivity,
  EmployeeRole,
} from '../ml/types.ts';

interface StoredUser {
  user: AdminUser;
  passwordHash: string;
  salt: string;
}

export interface StoredEmployee extends EmployeeAccount {
  passwordHash: string;
  salt: string;
}

/** Persistent storage for employee accounts. Implemented by SQLiteService. */
export interface EmployeeStore {
  saveEmployee(employee: StoredEmployee): void;
  getEmployeeById(id: string): StoredEmployee | null;
  findEmployee(field: 'username' | 'employee_id', value: string): StoredEmployee | null;
  listEmployees(): StoredEmployee[];
  insertEmployeeActivity(activity: EmployeeActivity): void;
  getEmployeeActivity(userId?: string, limit?: number): EmployeeActivity[];
}

export const EMPLOYEE_ROLES: readonly EmployeeRole[] = ['SECURITY_OPERATOR', 'ANALYST'];
export const MIN_PASSWORD_LENGTH = 8;

/** Random temporary password without look-alike characters, always containing every character class. */
export function generateTemporaryPassword(length = 16): string {
  const classes = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '!@#$%*?'];
  const all = classes.join('');
  const chars = classes.map((set) => set[crypto.randomInt(set.length)]);
  while (chars.length < length) chars.push(all[crypto.randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function publicEmployee({ passwordHash: _hash, salt: _salt, ...account }: StoredEmployee): EmployeeAccount {
  return account;
}

type Result<T = object> = ({ success: true } & T) | { success: false; error: string };

export class AuthService {
  private users: Map<string, StoredUser> = new Map();
  private activeSessions: Map<string, AdminSession> = new Map();
  private failedAttempts: Map<string, { count: number; lockedUntil?: number }> = new Map();
  private auditLogs: AuthAuditLog[] = [];
  private setupRequired = true;
  private envManaged = false;
  private readonly adminStorePath: string;
  private employees: EmployeeStore | null = null;
  private revokedTokenHashes: Set<string> = new Set();
  /** Compared against when a username does not exist, so both paths cost one scrypt call. */
  private readonly dummySalt = crypto.randomBytes(16).toString('hex');
  private readonly dummyHash = crypto.randomBytes(64).toString('hex');

  constructor(adminStorePath = path.join(resolveRuntimeDataDir(), 'admin-auth.json')) {
    this.adminStorePath = adminStorePath;
    this.initAdminFromEnv();
  }

  private getSessionSigningKey(): Buffer | null {
    const raw = (process.env.SESSION_SECRET || process.env.ADMIN_PASSCODE || '').trim();
    if (raw.length < 8) return null;
    return crypto.createHmac('sha256', 'sentinel-session-signing-v1').update(raw).digest();
  }

  private signStatelessToken(session: AdminSession): string | null {
    const key = this.getSessionSigningKey();
    if (!key) return null;
    const payload = Buffer.from(
      JSON.stringify({
        id: session.user.id,
        eid: session.user.employeeId,
        u: session.user.username,
        dn: session.user.displayName,
        r: session.user.role,
        em: session.user.email,
        iat: session.issuedAt,
        exp: session.expiresAt,
        mcp: Boolean(session.mustChangePassword),
        n: crypto.randomBytes(8).toString('hex'),
      }),
      'utf8'
    ).toString('base64url');
    const sig = crypto.createHmac('sha256', key).update(payload).digest('base64url');
    return `SEC2.${payload}.${sig}`;
  }

  private verifyStatelessToken(token: string): AdminSession | null {
    if (!token.startsWith('SEC2.')) return null;
    const key = this.getSessionSigningKey();
    if (!key) return null;
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    if (this.revokedTokenHashes.has(tokenHash)) return null;

    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [, payloadB64, sigB64] = parts;
    const expectedSig = crypto.createHmac('sha256', key).update(payloadB64).digest();
    let providedSig: Buffer;
    try {
      providedSig = Buffer.from(sigB64, 'base64url');
    } catch {
      return null;
    }
    if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
      return null;
    }

    try {
      const data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      if (!data || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
      if (data.r === 'SUPER_ADMIN') {
        const stored = this.users.get(String(data.u || '').toLowerCase());
        if (!stored) return null;
        return {
          token,
          user: { ...stored.user },
          issuedAt: Number(data.iat) || Date.now(),
          expiresAt: data.exp,
        };
      }
      const record = this.employees?.getEmployeeById(String(data.id || ''));
      if (!record || !record.active) return null;
      return {
        token,
        user: this.toSessionUser(record),
        issuedAt: Number(data.iat) || Date.now(),
        expiresAt: data.exp,
        mustChangePassword: record.mustChangePassword,
      };
    } catch {
      return null;
    }
  }

  private hashPassword(password: string, salt: string): string {
    return crypto.scryptSync(password, salt, 64).toString('hex');
  }

  private verifyPassword(password: string, salt: string, expectedHex: string): boolean {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }

  private initAdminFromEnv(): void {
    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    const envUsername = (process.env.ADMIN_USERNAME || 'admin').toLowerCase().trim();

    // Explicit environment credentials take priority over the locally persisted first-run account.
    if (envPasscode && envPasscode.length >= 8) {
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = this.hashPassword(envPasscode, salt);
      const adminUser: AdminUser = {
        id: 'USR-ADMIN-01',
        username: envUsername,
        displayName: 'Security Operations Administrator',
        role: 'SUPER_ADMIN',
        email: `${envUsername}@soc.local`,
        mfaEnabled: false,
        createdAt: Date.now(),
        lastLoginAt: 0,
      };
      this.users.set(envUsername, { user: adminUser, passwordHash, salt });
      this.setupRequired = false;
      this.envManaged = true;
      this.logAudit('SYSTEM_ACTION', envUsername, '127.0.0.1', 'System Boot', 'SUCCESS', 'Administrator account initialized from environment configuration.');
      return;
    }

    // First-run setup must survive server restarts. Store only a salted password hash, never plaintext.
    try {
      if (fs.existsSync(this.adminStorePath)) {
        const saved = JSON.parse(fs.readFileSync(this.adminStorePath, 'utf8')) as StoredUser;
        if (saved?.user?.username && saved?.salt && saved?.passwordHash) {
          const username = saved.user.username.toLowerCase().trim();
          this.users.set(username, { user: saved.user, salt: saved.salt, passwordHash: saved.passwordHash });
          this.setupRequired = false;
          this.logAudit('SYSTEM_ACTION', username, '127.0.0.1', 'System Boot', 'SUCCESS', 'Administrator account loaded from local salted-hash store.');
          return;
        }
      }
    } catch (error) {
      this.logAudit('SYSTEM_ACTION', 'system', '127.0.0.1', 'System Boot', 'WARNING', `Could not load saved administrator configuration: ${error instanceof Error ? error.message : 'invalid admin store'}`);
    }

    this.setupRequired = true;
    this.logAudit('SYSTEM_ACTION', 'system', '127.0.0.1', 'System Boot', 'WARNING', 'First-run setup pending: no ADMIN_PASSCODE or saved administrator account; awaiting administrator initialization.');
  }

  private persistAdminRecord(record: StoredUser): void {
    fs.mkdirSync(path.dirname(this.adminStorePath), { recursive: true });
    const temporaryPath = `${this.adminStorePath}.tmp`;
    fs.writeFileSync(temporaryPath, JSON.stringify(record, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(temporaryPath, this.adminStorePath);
    try { fs.chmodSync(this.adminStorePath, 0o600); } catch { /* Windows ACLs govern file access. */ }
  }

  public isSetupRequired(): boolean {
    return this.setupRequired;
  }

  /**
   * First-run inline administrator claim/setup when ADMIN_PASSCODE is not preconfigured.
   */
  public setupInitialAdmin(
    username: string,
    password: string,
    ipAddress = '127.0.0.1',
    userAgent?: string
  ): { success: boolean; session?: AdminSession; error?: string } {
    if (!this.setupRequired) {
      return { success: false, error: 'Administrator account is already configured.' };
    }

    const cleanUser = (username || '').toLowerCase().trim();
    if (!/^[a-z0-9._-]{3,32}$/.test(cleanUser)) {
      return { success: false, error: 'Username must be 3-32 alphanumeric characters (._- allowed).' };
    }
    if (typeof password !== 'string' || password.length < 8 || password.length > 256) {
      return { success: false, error: 'Passcode must be at least 8 characters long.' };
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = this.hashPassword(password, salt);

    const adminUser: AdminUser = {
      id: 'USR-ADMIN-01',
      username: cleanUser,
      displayName: 'Security Operations Administrator',
      role: 'SUPER_ADMIN',
      email: `${cleanUser}@soc.local`,
      mfaEnabled: false,
      createdAt: Date.now(),
      lastLoginAt: Date.now(),
    };

    const storedRecord = { user: adminUser, passwordHash, salt };
    try {
      this.persistAdminRecord(storedRecord);
    } catch (error) {
      return { success: false, error: `Could not save administrator setup to the data folder: ${error instanceof Error ? error.message : 'file write failed'}` };
    }
    this.users.set(cleanUser, storedRecord);
    this.setupRequired = false;

    const session = this.createSession(adminUser);
    this.logAudit('ADMIN_SETUP', cleanUser, ipAddress, userAgent, 'SUCCESS', 'Initial administrator account configured.');
    return { success: true, session };
  }

  private createSession(user: AdminUser, mustChangePassword?: boolean): AdminSession {
    const issuedAt = Date.now();
    const expiresAt = issuedAt + 12 * 3600 * 1000;
    const session: AdminSession = {
      token: `SEC-${crypto.randomBytes(32).toString('hex')}`,
      user: { ...user },
      issuedAt,
      expiresAt,
      ...(mustChangePassword !== undefined ? { mustChangePassword } : {}),
    };
    const signedToken = this.signStatelessToken(session);
    if (signedToken) {
      session.token = signedToken;
    }
    this.activeSessions.set(session.token, session);
    return session;
  }

  public login(
    username: string,
    password: string,
    ipAddress = '127.0.0.1',
    userAgent?: string
  ): { success: boolean; session?: AdminSession; error?: string } {
    if (this.setupRequired) {
      return {
        success: false,
        error: 'Initial administrator setup is required before signing in.',
      };
    }

    const cleanUser = (username || '').toLowerCase().trim();
    const attemptKey = `${cleanUser}_${ipAddress}`;
    const attempt = this.failedAttempts.get(attemptKey) || { count: 0 };

    if (attempt.lockedUntil && attempt.lockedUntil > Date.now()) {
      const remainingSecs = Math.ceil((attempt.lockedUntil - Date.now()) / 1000);
      this.logAudit('ACCOUNT_LOCKOUT', cleanUser, ipAddress, userAgent, 'CRITICAL', `Locked out. Retry in ${remainingSecs}s`);
      return {
        success: false,
        error: `Security Lockout Active: Too many failed attempts. Retry in ${remainingSecs} seconds.`,
      };
    }

    const record = this.users.get(cleanUser);
    const isValid = Boolean(
      record && typeof password === 'string' && password.length <= 256 && this.verifyPassword(password, record.salt, record.passwordHash)
    );

    if (!isValid) {
      attempt.count += 1;
      if (attempt.count >= 5) {
        attempt.lockedUntil = Date.now() + 15 * 60 * 1000;
        this.failedAttempts.set(attemptKey, attempt);
        this.logAudit('ACCOUNT_LOCKOUT', cleanUser, ipAddress, userAgent, 'CRITICAL', '5 failed login attempts triggered 15m lockout');
        return {
          success: false,
          error: 'Security Lockout Triggered: 5 consecutive failed attempts. Account locked for 15 minutes.',
        };
      }
      this.failedAttempts.set(attemptKey, attempt);
      this.logAudit('LOGIN_FAILED', cleanUser, ipAddress, userAgent, 'WARNING', `Invalid credentials (${attempt.count}/5)`);
      return {
        success: false,
        error: `Authentication failed. Invalid username or password (${5 - attempt.count} attempts remaining).`,
      };
    }

    this.failedAttempts.delete(attemptKey);
    record!.user.lastLoginAt = Date.now();
    const session = this.createSession(record!.user);
    this.logAudit('LOGIN_SUCCESS', cleanUser, ipAddress, userAgent, 'SUCCESS', 'Administrator signed in with SUPER_ADMIN role.');
    return { success: true, session };
  }

  public logout(token?: string, ipAddress = '127.0.0.1'): boolean {
    if (!token) return false;
    const session = this.getSession(token);
    if (!session) return false;

    this.activeSessions.delete(token);
    if (token.startsWith('SEC2.')) {
      this.revokedTokenHashes.add(crypto.createHash('sha256').update(token).digest('hex'));
    }
    if (session.user.role !== 'SUPER_ADMIN') {
      const record = this.employees?.getEmployeeById(session.user.id);
      if (record) this.recordEmployeeActivity(record, 'LOGOUT', 'Signed out.', ipAddress);
      this.logAudit('LOGOUT', session.user.username, ipAddress, undefined, 'SUCCESS', 'Employee signed out.');
      return true;
    }
    this.logAudit('LOGOUT', session.user.username, ipAddress, undefined, 'SUCCESS', 'Administrator signed out.');
    return true;
  }

  public getSession(token?: string): AdminSession | null {
    if (!token) return null;
    let session = this.activeSessions.get(token) || null;
    if (!session) {
      session = this.verifyStatelessToken(token);
      if (session) this.activeSessions.set(token, session);
    }
    if (!session) return null;
    if (session.expiresAt < Date.now()) {
      this.activeSessions.delete(token);
      return null;
    }
    if (session.user.role === 'SUPER_ADMIN') return session;
    // Employee sessions are re-checked against the database on every request, so deactivation
    // and role changes take effect immediately.
    const record = this.employees?.getEmployeeById(session.user.id);
    if (!record || !record.active) {
      this.activeSessions.delete(token);
      return null;
    }
    session.user = this.toSessionUser(record);
    session.mustChangePassword = record.mustChangePassword;
    return session;
  }

  public changePassword(
    username: string,
    oldPass: string,
    newPass: string,
    ipAddress = '127.0.0.1'
  ): { success: boolean; error?: string } {
    const cleanUser = (username || '').toLowerCase().trim();
    const record = this.users.get(cleanUser);
    if (!record) return { success: false, error: 'User not found' };

    if (this.envManaged) {
      return { success: false, error: 'This passcode comes from ADMIN_PASSCODE in .env. Change it there and restart the server.' };
    }

    if (typeof oldPass !== 'string' || !this.verifyPassword(oldPass, record.salt, record.passwordHash)) {
      return { success: false, error: 'Current password is incorrect' };
    }

    if (typeof newPass !== 'string' || newPass.length < 8 || newPass.length > 256) {
      return { success: false, error: 'New password must be 8 to 256 characters long' };
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const updated: StoredUser = { user: record.user, salt, passwordHash: this.hashPassword(newPass, salt) };
    try {
      this.persistAdminRecord(updated);
    } catch {
      return { success: false, error: 'Could not save the new password. The old password is still active.' };
    }
    this.users.set(cleanUser, updated);
    // Sign out every existing session for this account.
    for (const [token, session] of this.activeSessions) {
      if (session.user.role === 'SUPER_ADMIN' && session.user.username === cleanUser) this.activeSessions.delete(token);
    }
    this.logAudit('PASSWORD_CHANGE', cleanUser, ipAddress, undefined, 'SUCCESS', 'Administrator password updated.');
    return { success: true };
  }

  public getStatus(token?: string, ipAddress = '127.0.0.1'): AuthStatusResponse {
    const session = this.getSession(token);
    const firstAdmin = Array.from(this.users.keys())[0] || 'admin';
    const attemptKey = `${firstAdmin}_${ipAddress}`;
    const attempt = this.failedAttempts.get(attemptKey);

    const isLocked = Boolean(attempt?.lockedUntil && attempt.lockedUntil > Date.now());
    const lockoutRemainingSeconds = isLocked ? Math.ceil((attempt!.lockedUntil! - Date.now()) / 1000) : 0;

    if (session) {
      return {
        isAuthenticated: true,
        setupRequired: this.setupRequired,
        user: session.user,
        role: session.user.role,
        sessionRemainingMs: session.expiresAt - Date.now(),
        failedAttempts: attempt?.count || 0,
        isLocked: false,
        mustChangePassword: Boolean(session.mustChangePassword),
      };
    }

    return {
      isAuthenticated: false,
      setupRequired: this.setupRequired,
      user: null,
      role: 'GUEST',
      failedAttempts: attempt?.count || 0,
      isLocked,
      lockoutRemainingSeconds,
    };
  }

  // -------------------------------------------------------------
  // Employee accounts (SECURITY_OPERATOR / ANALYST)
  // -------------------------------------------------------------
  public attachEmployeeStore(store: EmployeeStore): void {
    this.employees = store;
  }

  private requireStore(): EmployeeStore {
    if (!this.employees) throw new Error('Employee storage is not ready.');
    return this.employees;
  }

  private toSessionUser(e: StoredEmployee): AdminUser {
    return {
      id: e.id,
      employeeId: e.employeeId,
      username: e.username,
      displayName: e.displayName,
      role: e.role,
      email: e.email,
      mfaEnabled: false,
      createdAt: e.createdAt,
      lastLoginAt: e.lastLoginAt,
    };
  }

  public recordEmployeeActivity(
    who: { id: string; employeeId?: string; username: string },
    action: string,
    details: string,
    ipAddress: string,
    status: EmployeeActivity['status'] = 'SUCCESS'
  ): void {
    this.employees?.insertEmployeeActivity({
      id: `ACT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      userId: who.id,
      employeeId: who.employeeId || '',
      username: who.username,
      action,
      details: details.slice(0, 500),
      ipAddress,
      status,
    });
  }

  private revokeEmployeeSessions(userId: string): void {
    for (const [token, session] of this.activeSessions) {
      if (session.user.id === userId) this.activeSessions.delete(token);
    }
  }

  public employeeLogin(
    username: string,
    password: string,
    ipAddress = '127.0.0.1',
    userAgent?: string
  ): { success: boolean; session?: AdminSession; error?: string } {
    const store = this.requireStore();
    const cleanUser = String(username || '').toLowerCase().trim().slice(0, 64);
    const attemptKey = `employee:${cleanUser}_${ipAddress}`;
    let attempt = this.failedAttempts.get(attemptKey) || { count: 0 };
    if (attempt.lockedUntil && attempt.lockedUntil <= Date.now()) attempt = { count: 0 };

    if (attempt.lockedUntil) {
      const remaining = Math.ceil((attempt.lockedUntil - Date.now()) / 1000);
      return { success: false, error: `Too many failed attempts. Retry in ${remaining} seconds.` };
    }

    const record = store.findEmployee('username', cleanUser);
    const usable = typeof password === 'string' && password.length <= 256;
    const matches =
      usable && this.verifyPassword(password, record?.salt ?? this.dummySalt, record?.passwordHash ?? this.dummyHash);

    if (!record || !matches) {
      attempt.count += 1;
      const locked = attempt.count >= 5;
      if (locked) attempt.lockedUntil = Date.now() + 15 * 60 * 1000;
      this.failedAttempts.set(attemptKey, attempt);
      if (record) {
        this.recordEmployeeActivity(
          record,
          locked ? 'ACCOUNT_LOCKED' : 'LOGIN_FAILED',
          locked ? '5 failed sign-ins: locked for 15 minutes from this address.' : `Invalid password (${attempt.count}/5).`,
          ipAddress,
          'FAILED'
        );
      }
      this.logAudit(locked ? 'ACCOUNT_LOCKOUT' : 'LOGIN_FAILED', cleanUser, ipAddress, userAgent, locked ? 'CRITICAL' : 'WARNING', 'Employee sign-in failed.');
      return {
        success: false,
        error: locked
          ? 'Too many failed attempts. Sign-in is locked for 15 minutes.'
          : `Authentication failed. Invalid username or password (${5 - attempt.count} attempts remaining).`,
      };
    }

    // Only reveal the account state to someone who knows the password.
    if (!record.active) {
      this.recordEmployeeActivity(record, 'LOGIN_BLOCKED', 'Sign-in attempt on a deactivated account.', ipAddress, 'FAILED');
      this.logAudit('LOGIN_FAILED', record.username, ipAddress, userAgent, 'WARNING', 'Deactivated employee attempted to sign in.');
      return { success: false, error: 'This account is deactivated. Contact your administrator.' };
    }

    this.failedAttempts.delete(attemptKey);
    const updated = { ...record, lastLoginAt: Date.now() };
    store.saveEmployee(updated);
    const session = this.createSession(this.toSessionUser(updated), updated.mustChangePassword);
    this.recordEmployeeActivity(updated, 'LOGIN_SUCCESS', `Signed in as ${updated.role}.`, ipAddress);
    this.logAudit('LOGIN_SUCCESS', updated.username, ipAddress, userAgent, 'SUCCESS', `Employee ${updated.employeeId} signed in with ${updated.role} role.`);
    return { success: true, session };
  }

  public changeEmployeePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    ipAddress = '127.0.0.1'
  ): { success: boolean; error?: string } {
    const store = this.requireStore();
    const record = store.getEmployeeById(userId);
    if (!record || !record.active) return { success: false, error: 'Account not available.' };
    if (
      typeof currentPassword !== 'string' ||
      currentPassword.length > 256 ||
      !this.verifyPassword(currentPassword, record.salt, record.passwordHash)
    ) {
      this.recordEmployeeActivity(record, 'PASSWORD_CHANGE', 'Current password was incorrect.', ipAddress, 'FAILED');
      return { success: false, error: 'Current password is incorrect' };
    }
    if (typeof newPassword !== 'string' || newPassword.length < MIN_PASSWORD_LENGTH || newPassword.length > 256) {
      return { success: false, error: `New password must be ${MIN_PASSWORD_LENGTH} to 256 characters long` };
    }
    if (newPassword === currentPassword) return { success: false, error: 'New password must differ from the current one' };
    if (newPassword.toLowerCase() === record.username) return { success: false, error: 'New password must differ from the username' };

    const salt = crypto.randomBytes(16).toString('hex');
    store.saveEmployee({
      ...record,
      salt,
      passwordHash: this.hashPassword(newPassword, salt),
      mustChangePassword: false,
      updatedAt: Date.now(),
    });
    this.revokeEmployeeSessions(record.id);
    this.recordEmployeeActivity(record, 'PASSWORD_CHANGE', 'Password changed by the employee.', ipAddress);
    this.logAudit('PASSWORD_CHANGE', record.username, ipAddress, undefined, 'SUCCESS', 'Employee password updated.');
    return { success: true };
  }

  public listEmployees(): EmployeeAccount[] {
    return this.requireStore().listEmployees().map(publicEmployee);
  }

  public getEmployeeActivity(userId?: string, limit?: number): EmployeeActivity[] {
    return this.requireStore().getEmployeeActivity(userId, limit);
  }

  public createEmployee(
    input: { employeeId?: unknown; username?: unknown; displayName?: unknown; email?: unknown; role?: unknown },
    actor: string,
    ipAddress = '127.0.0.1'
  ): Result<{ employee: EmployeeAccount; temporaryPassword: string }> {
    const store = this.requireStore();
    const text = (v: unknown) => (typeof v === 'string' ? v.trim() : '');
    const employeeId = text(input.employeeId).toUpperCase();
    const username = text(input.username).toLowerCase();
    const displayName = text(input.displayName) || username;
    const email = text(input.email) || `${username}@soc.local`;
    const role = input.role as EmployeeRole;

    if (!/^[A-Z0-9-]{3,24}$/.test(employeeId)) return { success: false, error: 'Employee ID must be 3-24 letters, digits or hyphens.' };
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) return { success: false, error: 'Username must be 3-32 alphanumeric characters (._- allowed).' };
    if (displayName.length > 80) return { success: false, error: 'Name must be 80 characters or fewer.' };
    if (email.length > 120 || !/^[^\s@<>]+@[^\s@<>]+$/.test(email)) return { success: false, error: 'Enter a valid email address.' };
    if (!EMPLOYEE_ROLES.includes(role)) return { success: false, error: 'Role must be SECURITY_OPERATOR or ANALYST.' };
    if (this.users.has(username)) return { success: false, error: 'That username belongs to an administrator.' };
    if (store.findEmployee('username', username)) return { success: false, error: 'That username is already in use.' };
    if (store.findEmployee('employee_id', employeeId)) return { success: false, error: 'That employee ID is already in use.' };

    const temporaryPassword = generateTemporaryPassword();
    const salt = crypto.randomBytes(16).toString('hex');
    const record: StoredEmployee = {
      id: `USR-EMP-${crypto.randomBytes(8).toString('hex').toUpperCase()}`,
      employeeId,
      username,
      displayName,
      email,
      role,
      salt,
      passwordHash: this.hashPassword(temporaryPassword, salt),
      active: true,
      mustChangePassword: true,
      createdAt: Date.now(),
      createdBy: actor,
      updatedAt: Date.now(),
      lastLoginAt: 0,
    };
    store.saveEmployee(record);
    this.recordEmployeeActivity(record, 'ACCOUNT_CREATED', `Created as ${role} by administrator ${actor}.`, ipAddress);
    this.logAudit('SYSTEM_ACTION', actor, ipAddress, undefined, 'SUCCESS', `Created employee ${employeeId} (${username}, ${role}).`);
    return { success: true, employee: publicEmployee(record), temporaryPassword };
  }

  private updateEmployee(
    id: string,
    changes: Partial<StoredEmployee>,
    action: string,
    details: string,
    actor: string,
    ipAddress: string
  ): Result<{ employee: EmployeeAccount }> {
    const store = this.requireStore();
    const record = store.getEmployeeById(id);
    if (!record) return { success: false, error: 'Employee not found.' };
    const updated = { ...record, ...changes, updatedAt: Date.now() };
    store.saveEmployee(updated);
    this.recordEmployeeActivity(updated, action, `${details} By administrator ${actor}.`, ipAddress);
    this.logAudit('SYSTEM_ACTION', actor, ipAddress, undefined, 'SUCCESS', `${record.employeeId}: ${details}`);
    return { success: true, employee: publicEmployee(updated) };
  }

  public setEmployeeActive(id: string, active: unknown, actor: string, ipAddress = '127.0.0.1') {
    if (typeof active !== 'boolean') return { success: false as const, error: 'active must be true or false.' };
    const result = this.updateEmployee(
      id, { active }, active ? 'ACCOUNT_ACTIVATED' : 'ACCOUNT_DEACTIVATED',
      active ? 'Account activated.' : 'Account deactivated.', actor, ipAddress
    );
    // Reactivating must never bring an old session back to life.
    if (result.success) this.revokeEmployeeSessions(id);
    return result;
  }

  public setEmployeeRole(id: string, role: unknown, actor: string, ipAddress = '127.0.0.1') {
    if (!EMPLOYEE_ROLES.includes(role as EmployeeRole)) {
      return { success: false as const, error: 'Role must be SECURITY_OPERATOR or ANALYST.' };
    }
    return this.updateEmployee(id, { role: role as EmployeeRole }, 'ROLE_CHANGED', `Role set to ${role}.`, actor, ipAddress);
  }

  public resetEmployeePassword(id: string, actor: string, ipAddress = '127.0.0.1'): Result<{ employee: EmployeeAccount; temporaryPassword: string }> {
    const temporaryPassword = generateTemporaryPassword();
    const salt = crypto.randomBytes(16).toString('hex');
    const result = this.updateEmployee(
      id,
      { salt, passwordHash: this.hashPassword(temporaryPassword, salt), mustChangePassword: true },
      'PASSWORD_RESET', 'Temporary password issued.', actor, ipAddress
    );
    if (result.success === false) return result;
    this.revokeEmployeeSessions(id);
    // A reset also clears any sign-in lockout for this account.
    const prefix = `employee:${result.employee.username}_`;
    for (const key of this.failedAttempts.keys()) if (key.startsWith(prefix)) this.failedAttempts.delete(key);
    return { success: true, employee: result.employee, temporaryPassword };
  }

  public recordSystemAudit(
    event: AuthAuditLog['event'],
    username: string,
    ipAddress: string,
    status: AuthAuditLog['status'],
    details: string
  ): void {
    this.logAudit(event, username, ipAddress, 'SOC Action', status, details);
  }

  public getAuditLogs(limit = 100): AuthAuditLog[] {
    return this.auditLogs.slice(0, limit);
  }

  private logAudit(
    event: AuthAuditLog['event'],
    username: string,
    ipAddress: string,
    userAgent: string | undefined,
    status: AuthAuditLog['status'],
    details: string
  ): void {
    const log: AuthAuditLog = {
      id: `AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      event,
      username,
      ipAddress,
      userAgent: userAgent || 'SOC Portal',
      status,
      details,
    };
    this.auditLogs.unshift(log);
    if (this.auditLogs.length > 500) this.auditLogs.pop();
  }
}
