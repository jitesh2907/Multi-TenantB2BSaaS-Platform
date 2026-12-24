import type { ServerResponse } from 'node:http';
import type { MembershipRole } from '../auth/jwt.ts';
import { requirePermission } from '../auth/rbac.ts';
import type {
  AuditLogFilter,
  AuditLogRecord,
  AuditLogRepository,
  CreateAuditLogInput,
} from '../stores/types.ts';
import { AuthError } from './authService.ts';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface AuditQueryInput {
  actorId?: string;
  action?: string;
  from?: string;
  to?: string;
  page?: number;
  limit?: number;
}

export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  let text = typeof value === 'string' ? value : JSON.stringify(value);
  // Neutralize spreadsheet formula injection on string values
  if (typeof value === 'string' && /^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function formatAuditLogCsvRow(log: AuditLogRecord): string {
  return [
    escapeCsvCell(log.id),
    escapeCsvCell(log.tenant_id),
    escapeCsvCell(log.actor_id),
    escapeCsvCell(log.action),
    escapeCsvCell(log.target_type),
    escapeCsvCell(log.target_id),
    escapeCsvCell(log.metadata),
    escapeCsvCell(log.ip_address),
    escapeCsvCell(log.user_agent),
    escapeCsvCell(log.created_at instanceof Date ? log.created_at.toISOString() : log.created_at),
  ].join(',');
}

export function parseAuditFilter(input: AuditQueryInput): AuditLogFilter {
  const filter: AuditLogFilter = {};

  if (input.actorId) {
    if (!UUID_REGEX.test(input.actorId)) {
      throw new AuthError(400, 'actor_id must be a valid UUID.');
    }
    filter.actorId = input.actorId;
  }

  if (input.action) {
    filter.action = input.action.trim();
  }

  if (input.from) {
    const parsedFrom = new Date(input.from);
    if (Number.isNaN(parsedFrom.getTime())) {
      throw new AuthError(400, 'from must be a valid ISO-8601 date.');
    }
    filter.from = parsedFrom;
  }

  if (input.to) {
    const parsedTo = new Date(input.to);
    if (Number.isNaN(parsedTo.getTime())) {
      throw new AuthError(400, 'to must be a valid ISO-8601 date.');
    }
    filter.to = parsedTo;
  }

  return filter;
}

export class AuditService {
  private readonly auditRepo: AuditLogRepository;

  constructor(auditRepo: AuditLogRepository) {
    this.auditRepo = auditRepo;
  }

  async record(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    return this.auditRepo.append(input);
  }

  async listLogs(
    actorRole: MembershipRole,
    tenantId: string,
    query: AuditQueryInput,
  ): Promise<{
    page: number;
    limit: number;
    total: number;
    has_more: boolean;
    audit_logs: AuditLogRecord[];
  }> {
    requirePermission(actorRole, 'audit_logs:read');
    const filter = parseAuditFilter(query);

    const page = Number.isFinite(query.page) && (query.page ?? 0) >= 1 ? Math.floor(query.page!) : 1;
    const rawLimit =
      Number.isFinite(query.limit) && (query.limit ?? 0) >= 1 ? Math.floor(query.limit!) : 25;
    const limit = Math.min(rawLimit, 100);

    const { items, total } = await this.auditRepo.listPaginated(tenantId, filter, { page, limit });
    return {
      page,
      limit,
      total,
      has_more: page * limit < total,
      audit_logs: items,
    };
  }

  async streamCsvExport(
    actorRole: MembershipRole,
    tenantId: string,
    query: AuditQueryInput,
    res: ServerResponse,
    extraHeaders: Record<string, string> = {},
  ): Promise<void> {
    requirePermission(actorRole, 'audit_logs:read');
    const filter = parseAuditFilter(query);

    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="audit-logs-${tenantId}.csv"`,
      'Cache-Control': 'no-store',
      ...extraHeaders,
    });

    res.write(
      'id,tenant_id,actor_id,action,target_type,target_id,metadata,ip_address,user_agent,created_at\n',
    );

    for await (const batch of this.auditRepo.streamFiltered(tenantId, filter, 200)) {
      const chunk = batch.map(formatAuditLogCsvRow).join('\n') + '\n';
      res.write(chunk);
    }

    res.end();
  }
}
