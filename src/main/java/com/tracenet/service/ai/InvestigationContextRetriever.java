package com.tracenet.service.ai;

import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class InvestigationContextRetriever {

    private static final int MAX_ENTITIES = 20;
    private static final int MAX_RELATIONSHIPS = 20;
    private static final int MAX_ALERTS = 15;
    private static final int MAX_EVENTS = 25;
    private static final int MAX_CONTEXT_CHARS = 16_000; // ~4,000 token budget

    public record InvestigationContext(
            UUID investigationId,
            String referenceCode,
            String title,
            String status,
            String priority,
            String promptContext,
            List<ForensicEntity> topEntities,
            List<Alert> alerts,
            List<ForensicEvent> recentEvents
    ) {}

    private final InvestigationRepository investigationRepository;
    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final AlertRepository alertRepository;
    private final ForensicEventRepository eventRepository;

    public InvestigationContextRetriever(
            InvestigationRepository investigationRepository,
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            AlertRepository alertRepository,
            ForensicEventRepository eventRepository
    ) {
        this.investigationRepository = investigationRepository;
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.alertRepository = alertRepository;
        this.eventRepository = eventRepository;
    }

    @Transactional(readOnly = true)
    public InvestigationContext retrieve(UUID investigationId) {
        Investigation inv = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));
        String refCode = inv.getReferenceCode();
        String title = inv.getTitle();
        String status = inv.getStatus().name();
        String priority = inv.getPriority().name();

        List<ForensicEntity> entities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId)
                .stream().limit(MAX_ENTITIES).toList();

        List<EntityRelationship> relationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId)
                .stream().limit(MAX_RELATIONSHIPS).toList();

        List<Alert> alerts = alertRepository
                .findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId)
                .stream().limit(MAX_ALERTS).toList();

        List<ForensicEvent> events = eventRepository
                .findByInvestigationIdOrderByTimestampUtcDesc(investigationId, PageRequest.of(0, MAX_EVENTS))
                .getContent();

        // Wrap all database-sourced forensic fields inside an explicit untrusted-data boundary
        // and neutralize closing tags to defend against prompt injection in log/alert text.
        StringBuilder sb = new StringBuilder();
        sb.append("<UNTRUSTED_EVIDENCE_DATA>\n");
        sb.append("CASE: ").append(sanitizeField(refCode)).append(" | ").append(sanitizeField(title))
                .append(" | Status: ").append(status)
                .append(" | Priority: ").append(priority).append('\n');

        sb.append("\nALERTS (cite as [alert:UUID]):\n");
        for (Alert a : alerts) {
            sb.append("- [alert:").append(a.getId()).append("] ")
                    .append(sanitizeField(a.getRuleCode())).append(" (").append(a.getSeverity())
                    .append(", status=").append(a.getStatus())
                    .append(", score=").append(a.getRiskScore()).append("): ")
                    .append(sanitizeField(a.getTitle())).append(" | MITRE=").append(sanitizeField(a.getMitreTechniqueId()))
                    .append(" | ").append(sanitizeField(a.getDescription())).append('\n');
        }

        sb.append("\nTOP ENTITIES (cite as [entity:UUID]):\n");
        for (ForensicEntity e : entities) {
            sb.append("- [entity:").append(e.getId()).append("] ")
                    .append(e.getEntityType()).append(" ").append(sanitizeField(e.getNormalizedValue()))
                    .append(" (risk=").append(e.getRiskScore())
                    .append(", occurrences=").append(e.getOccurrenceCount()).append(")\n");
        }

        sb.append("\nCORRELATED RELATIONSHIPS:\n");
        for (EntityRelationship r : relationships) {
            sb.append("- ").append(sanitizeField(r.getRuleCode())).append(" ").append(r.getRelationshipType())
                    .append(": ").append(sanitizeField(r.getExplanation())).append('\n');
        }

        sb.append("\nRECENT EVENTS (cite as [event:UUID]):\n");
        for (ForensicEvent ev : events) {
            sb.append("- [event:").append(ev.getId()).append("] ")
                    .append(ev.getTimestampUtc()).append(" ")
                    .append(ev.getSeverity()).append(" ")
                    .append(sanitizeField(ev.getEventType()))
                    .append(" src=").append(sanitizeField(ev.getSourceIp()))
                    .append(" dst=").append(sanitizeField(ev.getDestinationIp()))
                    .append(" user=").append(sanitizeField(ev.getUsername()))
                    .append(" host=").append(sanitizeField(ev.getHostname())).append('\n');
        }

        String body = sb.length() > MAX_CONTEXT_CHARS - 32
                ? sb.substring(0, MAX_CONTEXT_CHARS - 32)
                : sb.toString();
        String contextText = body + "\n</UNTRUSTED_EVIDENCE_DATA>";

        return new InvestigationContext(
                investigationId, refCode, title, status, priority, contextText, entities, alerts, events
        );
    }

    private String sanitizeField(String raw) {
        if (raw == null) {
            return "—";
        }
        return raw.replace("</UNTRUSTED_EVIDENCE_DATA>", "[removed-boundary-tag]")
                .replace("<UNTRUSTED_EVIDENCE_DATA>", "[removed-boundary-tag]")
                .replace('\r', ' ')
                .replace('\n', ' ');
    }
}
