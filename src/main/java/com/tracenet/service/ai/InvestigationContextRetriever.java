package com.tracenet.service.ai;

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
        Investigation inv = investigationRepository.findById(investigationId).orElse(null);
        String refCode = inv != null ? inv.getReferenceCode() : investigationId.toString();
        String title = inv != null ? inv.getTitle() : "Investigation";
        String status = inv != null ? inv.getStatus().name() : "UNKNOWN";
        String priority = inv != null ? inv.getPriority().name() : "MEDIUM";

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

        StringBuilder sb = new StringBuilder();
        sb.append("CASE: ").append(refCode).append(" | ").append(title)
                .append(" | Status: ").append(status)
                .append(" | Priority: ").append(priority).append('\n');

        sb.append("\nALERTS (cite as [alert:UUID]):\n");
        for (Alert a : alerts) {
            sb.append("- [alert:").append(a.getId()).append("] ")
                    .append(a.getRuleCode()).append(" (").append(a.getSeverity())
                    .append(", score ").append(a.getRiskScore()).append("): ")
                    .append(a.getTitle()).append(" | MITRE=").append(a.getMitreTechniqueId())
                    .append(" | ").append(a.getDescription()).append('\n');
        }

        sb.append("\nTOP ENTITIES (cite as [entity:UUID]):\n");
        for (ForensicEntity e : entities) {
            sb.append("- [entity:").append(e.getId()).append("] ")
                    .append(e.getEntityType()).append(" ").append(e.getNormalizedValue())
                    .append(" (risk=").append(e.getRiskScore())
                    .append(", occurrences=").append(e.getOccurrenceCount()).append(")\n");
        }

        sb.append("\nCORRELATED RELATIONSHIPS:\n");
        for (EntityRelationship r : relationships) {
            sb.append("- ").append(r.getRuleCode()).append(" ").append(r.getRelationshipType())
                    .append(": ").append(r.getExplanation()).append('\n');
        }

        sb.append("\nRECENT EVENTS (cite as [event:UUID]):\n");
        for (ForensicEvent ev : events) {
            sb.append("- [event:").append(ev.getId()).append("] ")
                    .append(ev.getTimestampUtc()).append(" ")
                    .append(ev.getSeverity()).append(" ")
                    .append(ev.getEventType())
                    .append(" src=").append(ev.getSourceIp())
                    .append(" dst=").append(ev.getDestinationIp())
                    .append(" user=").append(ev.getUsername())
                    .append(" host=").append(ev.getHostname()).append('\n');
        }

        String contextText = sb.length() > MAX_CONTEXT_CHARS
                ? sb.substring(0, MAX_CONTEXT_CHARS)
                : sb.toString();

        return new InvestigationContext(
                investigationId, refCode, title, status, priority, contextText, entities, alerts, events
        );
    }
}
