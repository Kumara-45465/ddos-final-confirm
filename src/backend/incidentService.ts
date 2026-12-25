import crypto from 'crypto';
import { AdminUser, Incident, IncidentStatus, IncidentUpdate } from '../ml/types.ts';
import type { SQLiteService } from './db.ts';

export const INCIDENT_STATUSES: readonly IncidentStatus[] = ['NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED'];
export const MAX_NOTE_LENGTH = 2000;

export class IncidentError extends Error {
  readonly status: 400 | 404;
  constructor(message: string, status: 400 | 404 = 400) {
    super(message);
    this.status = status;
  }
}

/**
 * Incident handling for security alerts. Deliberately receives only the database:
 * it has no reference to the firewall or simulation services, so it cannot block or release anything.
 */
export class IncidentService {
  private readonly db: SQLiteService;
  constructor(db: SQLiteService) {
    this.db = db;
  }

  private mustFind(alertId: string): Incident {
    const incident = this.db.getIncident(alertId);
    if (!incident) throw new IncidentError('Incident not found.', 404);
    return incident;
  }

  private cleanNote(note: unknown): string {
    if (note === undefined || note === null) return '';
    if (typeof note !== 'string') throw new IncidentError('Note must be text.');
    const trimmed = note.trim();
    if (trimmed.length > MAX_NOTE_LENGTH) throw new IncidentError(`Note must be ${MAX_NOTE_LENGTH} characters or fewer.`);
    return trimmed;
  }

  private record(
    incident: Incident,
    actor: AdminUser,
    action: IncidentUpdate['action'],
    toStatus: IncidentStatus,
    note: string
  ): Incident {
    this.db.saveIncidentUpdate({
      id: `INC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      alertId: incident.id,
      timestamp: Date.now(),
      employeeId: actor.employeeId || actor.id,
      username: actor.username,
      actorRole: actor.role,
      action,
      fromStatus: incident.status,
      toStatus,
      note,
    });
    return this.mustFind(incident.id);
  }

  /** Acknowledging never moves an incident backwards from Investigating or Resolved. */
  acknowledge(alertId: string, actor: AdminUser): Incident {
    const incident = this.mustFind(alertId);
    if (incident.status !== 'NEW') return incident;
    return this.record(incident, actor, 'ACKNOWLEDGE', 'ACKNOWLEDGED', '');
  }

  setStatus(alertId: string, status: unknown, note: unknown, actor: AdminUser): Incident {
    if (!INCIDENT_STATUSES.includes(status as IncidentStatus)) {
      throw new IncidentError(`Status must be one of ${INCIDENT_STATUSES.join(', ')}.`);
    }
    const text = this.cleanNote(note);
    const incident = this.mustFind(alertId);
    if (incident.status === status) throw new IncidentError('The incident already has that status.');
    return this.record(incident, actor, 'STATUS_CHANGE', status as IncidentStatus, text);
  }

  addNote(alertId: string, note: unknown, actor: AdminUser): Incident {
    const text = this.cleanNote(note);
    if (!text) throw new IncidentError('Note cannot be empty.');
    const incident = this.mustFind(alertId);
    return this.record(incident, actor, 'NOTE', incident.status, text);
  }

  list(status?: unknown, limit?: number): Incident[] {
    const filter = INCIDENT_STATUSES.includes(status as IncidentStatus) ? (status as IncidentStatus) : undefined;
    return this.db.getIncidents(filter, limit);
  }

  history(alertId: string): { incident: Incident; updates: IncidentUpdate[] } {
    return { incident: this.mustFind(alertId), updates: this.db.getIncidentUpdates(alertId) };
  }
}
