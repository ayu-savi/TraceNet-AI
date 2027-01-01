package com.tracenet.api.reconstruction;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse;
import com.tracenet.service.reconstruction.AttackReconstructionService;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/reconstruction")
public class ReconstructionController {

    private final AttackReconstructionService reconstructionService;

    public ReconstructionController(AttackReconstructionService reconstructionService) {
        this.reconstructionService = reconstructionService;
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AttackReconstructionResponse>> getReconstruction(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) String mitreTechniqueId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant startUtc,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant endUtc,
            @RequestParam(defaultValue = "300") int maxEvents
    ) {
        AttackReconstructionResponse response = reconstructionService.reconstruct(
                investigationId, mitreTechniqueId, startUtc, endUtc, maxEvents
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
