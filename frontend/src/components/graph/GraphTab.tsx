import React, { useEffect, useRef, useState } from 'react';
import cytoscape, { Core, ElementDefinition, LayoutOptions } from 'cytoscape';
import fcose from 'cytoscape-fcose';
import dagre from 'cytoscape-dagre';
import { useMutation, useQuery } from '@tanstack/react-query';
import { expandGraphNode, getInvestigationGraph } from '../../api/graph';
import { GraphEdgeDto, GraphNodeDto, GraphResponse } from '../../types/graph';
import { EntityType, RelationshipType } from '../../types/entity';
import { ENTITY_NODE_COLORS, RULE_EDGE_COLORS, VIZ_THEME } from '../../theme/vizTheme';
import {
  AlertTriangle,
  Expand,
  Maximize2,
  Network,
  RefreshCw,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';

let extensionsRegistered = false;
function ensureExtensions() {
  if (!extensionsRegistered) {
    cytoscape.use(fcose);
    cytoscape.use(dagre);
    extensionsRegistered = true;
  }
}

const ENTITY_TYPE_OPTIONS: Array<{ value: '' | EntityType; label: string }> = [
  { value: '', label: 'All Entity Types' },
  { value: 'IP_ADDRESS', label: 'IP Address' },
  { value: 'DOMAIN', label: 'Domain' },
  { value: 'USER_ACCOUNT', label: 'User Account' },
  { value: 'HOSTNAME', label: 'Hostname' },
  { value: 'EMAIL_ADDRESS', label: 'Email' },
  { value: 'FILE_HASH', label: 'File Hash' },
  { value: 'URL', label: 'URL' },
];

const REL_TYPE_OPTIONS: Array<{ value: '' | RelationshipType; label: string }> = [
  { value: '', label: 'All Relationships' },
  { value: 'BRUTE_FORCE_TARGET', label: 'Brute Force Target' },
  { value: 'LOGIN_AFTER_FAILURE', label: 'Login After Failure' },
  { value: 'COMMUNICATED_WITH', label: 'Communicated With' },
  { value: 'QUERIED_DOMAIN', label: 'Queried Domain' },
  { value: 'PIVOTED_TO', label: 'Pivoted To' },
];

const RULE_OPTIONS = ['', 'R-AUTH-001', 'R-AUTH-002', 'R-NET-001', 'R-PIVOT-001'];

function buildLayoutOptions(layoutName: 'fcose' | 'dagre'): LayoutOptions {
  if (layoutName === 'dagre') {
    return {
      name: 'dagre',
      animate: false,
      fit: true,
      padding: 40,
    } as LayoutOptions;
  }
  return {
    name: 'fcose',
    animate: false,
    fit: true,
    padding: 40,
    idealEdgeLength: 110,
    nodeRepulsion: 6500,
  } as unknown as LayoutOptions;
}

function toElements(graph: GraphResponse): ElementDefinition[] {
  const nodeElements: ElementDefinition[] = graph.nodes.map((node) => ({
    group: 'nodes',
    data: {
      id: node.id,
      label: node.displayName.length > 22 ? `${node.displayName.slice(0, 20)}…` : node.displayName,
      entityType: node.entityType,
      color: ENTITY_NODE_COLORS[node.entityType] || VIZ_THEME.axisText,
      size: Math.min(60, Math.max(26, 24 + node.degree * 4 + Math.round(node.riskScore / 6))),
      isCentral: node.isCentral ? 1 : 0,
      raw: node,
    },
  }));

  const edgeElements: ElementDefinition[] = graph.edges.map((edge) => ({
    group: 'edges',
    data: {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.ruleCode || edge.relationshipType,
      color: (edge.ruleCode && RULE_EDGE_COLORS[edge.ruleCode]) || VIZ_THEME.borderStrong,
      width: Math.min(5, Math.max(1.5, 1 + edge.weight * 0.4)),
      raw: edge,
    },
  }));

  return [...nodeElements, ...edgeElements];
}

function mergeGraphData(base: GraphResponse, addition: GraphResponse): GraphResponse {
  const nodeMap = new Map<string, GraphNodeDto>();
  for (const n of base.nodes) nodeMap.set(n.id, n);
  for (const n of addition.nodes) {
    if (!nodeMap.has(n.id)) nodeMap.set(n.id, n);
  }
  const edgeMap = new Map<string, GraphEdgeDto>();
  for (const e of base.edges) edgeMap.set(e.id, e);
  for (const e of addition.edges) {
    if (!edgeMap.has(e.id)) edgeMap.set(e.id, e);
  }
  return {
    ...base,
    nodes: Array.from(nodeMap.values()),
    edges: Array.from(edgeMap.values()),
    totalNodes: Math.max(base.totalNodes, nodeMap.size),
    totalEdges: Math.max(base.totalEdges, edgeMap.size),
  };
}

interface GraphTabProps {
  investigationId: string;
}

export const GraphTab: React.FC<GraphTabProps> = ({ investigationId }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  const [layoutName, setLayoutName] = useState<'fcose' | 'dagre'>('fcose');
  const [entityTypeFilter, setEntityTypeFilter] = useState<'' | EntityType>('');
  const [relTypeFilter, setRelTypeFilter] = useState<'' | RelationshipType>('');
  const [ruleCodeFilter, setRuleCodeFilter] = useState('');
  const [minConfidence, setMinConfidence] = useState(0);

  const [expandedOverlay, setExpandedOverlay] = useState<{
    key: string;
    graph: GraphResponse;
  } | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNodeDto | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeDto | null>(null);

  const queryCacheKey = JSON.stringify({
    investigationId,
    entityTypeFilter,
    relTypeFilter,
    ruleCodeFilter,
    minConfidence,
  });

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['graph', investigationId, { entityTypeFilter, relTypeFilter, ruleCodeFilter, minConfidence }],
    queryFn: () =>
      getInvestigationGraph(investigationId, {
        entityTypes: entityTypeFilter ? [entityTypeFilter] : undefined,
        relationshipTypes: relTypeFilter ? [relTypeFilter] : undefined,
        ruleCodes: ruleCodeFilter ? [ruleCodeFilter] : undefined,
        minConfidence: minConfidence > 0 ? minConfidence : undefined,
      }),
  });

  const graphState =
    expandedOverlay && expandedOverlay.key === queryCacheKey
      ? expandedOverlay.graph
      : (data ?? null);

  const expandMutation = useMutation({
    mutationFn: (entityId: string) => expandGraphNode(investigationId, entityId),
    onSuccess: (subgraph) => {
      setExpandedOverlay((prev) => {
        const base = prev && prev.key === queryCacheKey ? prev.graph : data;
        return {
          key: queryCacheKey,
          graph: base ? mergeGraphData(base, subgraph) : subgraph,
        };
      });
    },
  });

  useEffect(() => {
    ensureExtensions();
    const container = containerRef.current;
    if (!container || !graphState) {
      return;
    }

    const cy = cytoscape({
      container,
      elements: toElements(graphState),
      hideEdgesOnViewport: true,
      textureOnViewport: true,
      minZoom: 0.2,
      maxZoom: 3,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'background-color': 'data(color)',
            width: 'data(size)',
            height: 'data(size)',
            color: VIZ_THEME.labelText,
            'font-size': 10,
            'font-family': '"JetBrains Mono", ui-monospace, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 7,
            'text-outline-color': VIZ_THEME.canvasBg,
            'text-outline-width': 2.5,
            'border-width': 2,
            'border-color': VIZ_THEME.surface,
          },
        },
        {
          selector: 'node[isCentral = 1]',
          style: {
            'border-width': 3,
            'border-color': VIZ_THEME.pulse,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-width': 4,
            'border-color': VIZ_THEME.pulseSoft,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 'data(width)',
            'line-color': 'data(color)',
            'target-arrow-color': 'data(color)',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            opacity: 0.85,
            label: 'data(label)',
            'font-size': 8,
            'font-family': '"JetBrains Mono", ui-monospace, monospace',
            color: VIZ_THEME.mutedText,
            'text-background-color': VIZ_THEME.canvasBg,
            'text-background-opacity': 0.9,
            'text-background-padding': '2px',
          },
        },
        {
          selector: 'edge:selected',
          style: {
            width: 4,
            'line-color': VIZ_THEME.pulseSoft,
            'target-arrow-color': VIZ_THEME.pulseSoft,
          },
        },
      ],
      layout: buildLayoutOptions(layoutName),
    });

    cy.on('tap', 'node', (evt) => {
      const nodeData = evt.target.data('raw') as GraphNodeDto;
      setSelectedNode(nodeData);
      setSelectedEdge(null);
    });

    cy.on('tap', 'edge', (evt) => {
      const edgeData = evt.target.data('raw') as GraphEdgeDto;
      setSelectedEdge(edgeData);
      setSelectedNode(null);
    });

    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        setSelectedEdge(null);
      }
    });

    cyRef.current = cy;

    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [graphState, layoutName]);

  const handleZoom = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: Math.max(0.2, Math.min(3, cy.zoom() * factor)),
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };

  const handleFit = () => {
    cyRef.current?.fit(undefined, 40);
  };

  return (
    <div className="space-y-4">
      {/* Filter & Layout Toolbar */}
      <div className="tn-panel p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <select
            value={entityTypeFilter}
            onChange={(e) => setEntityTypeFilter(e.target.value as '' | EntityType)}
            className="tn-select w-full"
          >
            {ENTITY_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value || 'all'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <select
            value={relTypeFilter}
            onChange={(e) => setRelTypeFilter(e.target.value as '' | RelationshipType)}
            className="tn-select w-full"
          >
            {REL_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value || 'all'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <select
            value={ruleCodeFilter}
            onChange={(e) => setRuleCodeFilter(e.target.value)}
            className="tn-select w-full"
          >
            {RULE_OPTIONS.map((rule) => (
              <option key={rule || 'all'} value={rule}>
                {rule || 'All Correlation Rules'}
              </option>
            ))}
          </select>

          <div className="flex items-center gap-2.5 px-3 py-2 bg-carbon-925 border border-line-subtle rounded-xl">
            <span className="text-[11px] font-mono text-ink-400 whitespace-nowrap">
              Conf ≥ {Math.round(minConfidence * 100)}%
            </span>
            <input
              type="range"
              min={0}
              max={1}
              step={0.05}
              value={minConfidence}
              onChange={(e) => setMinConfidence(parseFloat(e.target.value))}
              className="w-full accent-pulse-400"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-line-subtle">
          <div className="flex items-center gap-1.5 text-xs font-mono">
            <span className="text-ink-500 mr-1">Layout:</span>
            <button
              type="button"
              onClick={() => setLayoutName('fcose')}
              className={`px-3 py-1 rounded-lg border transition-colors ${
                layoutName === 'fcose'
                  ? 'bg-pulse-400/15 text-pulse-300 border-pulse-400/40'
                  : 'bg-carbon-925 text-ink-400 border-line-subtle hover:text-ink-100'
              }`}
            >
              fCoSE (Force)
            </button>
            <button
              type="button"
              onClick={() => setLayoutName('dagre')}
              className={`px-3 py-1 rounded-lg border transition-colors ${
                layoutName === 'dagre'
                  ? 'bg-pulse-400/15 text-pulse-300 border-pulse-400/40'
                  : 'bg-carbon-925 text-ink-400 border-line-subtle hover:text-ink-100'
              }`}
            >
              Dagre (Hierarchy)
            </button>
          </div>

          <div className="flex items-center gap-1.5">
            <button type="button" onClick={() => handleZoom(1.25)} title="Zoom in" className="tn-btn-icon">
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button type="button" onClick={() => handleZoom(0.8)} title="Zoom out" className="tn-btn-icon">
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button type="button" onClick={handleFit} title="Fit to screen" className="tn-btn-icon">
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
            <button type="button" onClick={() => refetch()} title="Reload graph" className="tn-btn-icon">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Pruning Warning Banner */}
      {graphState?.pruned && (
        <div className="p-3.5 rounded-xl bg-flare-400/10 border border-flare-400/35 flex items-center gap-2 text-xs font-mono text-flare-300">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          <span>
            Graph pruned to top {graphState.nodes.length} of {graphState.totalNodes} nodes ranked by
            risk score &amp; degree centrality. Apply filters or expand individual nodes to inspect
            more.
          </span>
        </div>
      )}

      {/* Canvas + Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        <div className="lg:col-span-3 bg-carbon-950 border border-line-subtle rounded-2xl relative overflow-hidden h-[560px] shadow-panel">
          {isLoading ? (
            <div className="h-full flex items-center justify-center font-mono text-xs text-ink-400">
              Building relationship graph…
            </div>
          ) : isError ? (
            <div className="h-full flex items-center justify-center font-mono text-xs text-crimson-300">
              Failed to load relationship graph.
            </div>
          ) : graphState && graphState.nodes.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center font-mono text-xs text-ink-400 space-y-2 p-6 text-center">
              <Network className="w-8 h-8 text-ink-600" />
              <div>No entities or relationships found for the current filters.</div>
              <div className="text-[11px] text-ink-500">
                Upload evidence and run an Analysis Pass in the Entities tab first.
              </div>
            </div>
          ) : (
            <div ref={containerRef} className="w-full h-full" />
          )}

          {/* Legend */}
          <div className="absolute bottom-3 left-3 bg-carbon-900/90 backdrop-blur-md border border-line-subtle rounded-xl px-3 py-2 flex flex-wrap gap-2.5 text-[10px] font-mono text-ink-300 pointer-events-none">
            {Object.entries(ENTITY_NODE_COLORS).map(([type, color]) => (
              <span key={type} className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: color }} />
                <span>{type.replace('_', ' ')}</span>
              </span>
            ))}
          </div>
        </div>

        {/* Side Inspector */}
        <div className="tn-panel p-5 h-[560px] overflow-y-auto font-mono text-xs space-y-4">
          <div className="flex items-center justify-between border-b border-line-subtle pb-3">
            <span className="tn-section-label text-ink-200">Inspector</span>
            {(selectedNode || selectedEdge) && (
              <button
                type="button"
                onClick={() => {
                  setSelectedNode(null);
                  setSelectedEdge(null);
                }}
                className="tn-btn-icon"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {selectedNode ? (
            <div className="space-y-4">
              <div className="space-y-1">
                <div className="text-[10px] text-ink-500">ENTITY</div>
                <div className="font-display text-sm font-semibold text-ink-100 break-all">
                  {selectedNode.displayName}
                </div>
                <div className="text-[11px] text-pulse-300 break-all">
                  {selectedNode.normalizedValue}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500">RISK</div>
                  <div className="text-flare-300 font-semibold mt-0.5">
                    {selectedNode.riskScore} / 100
                  </div>
                </div>
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500">DEGREE</div>
                  <div className="text-signal-300 font-semibold mt-0.5">{selectedNode.degree}</div>
                </div>
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle col-span-2">
                  <div className="text-[10px] text-ink-500">OCCURRENCES</div>
                  <div className="text-ink-200 mt-0.5">{selectedNode.occurrenceCount} events</div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => expandMutation.mutate(selectedNode.id)}
                disabled={expandMutation.isPending}
                className="tn-btn-primary w-full py-2.5"
              >
                <Expand className="w-3.5 h-3.5" />
                <span>
                  {expandMutation.isPending ? 'Expanding…' : 'Expand 1-Hop Neighbors'}
                </span>
              </button>
            </div>
          ) : selectedEdge ? (
            <div className="space-y-4">
              <div className="space-y-1">
                <div className="text-[10px] text-ink-500">RELATIONSHIP</div>
                <div className="font-display text-sm font-semibold text-pulse-300">
                  {selectedEdge.relationshipType}
                </div>
                {selectedEdge.ruleCode && (
                  <div className="text-[11px] text-signal-300">Rule: {selectedEdge.ruleCode}</div>
                )}
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500">CONFIDENCE</div>
                  <div className="text-mint-300 font-semibold mt-0.5">
                    {Math.round(Number(selectedEdge.confidenceScore) * 100)}%
                  </div>
                </div>
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500">EVIDENCE</div>
                  <div className="text-ink-200 mt-0.5">{selectedEdge.supportingEventCount}</div>
                </div>
              </div>

              <div>
                <div className="text-[10px] text-ink-500 mb-1.5">EXPLANATION</div>
                <p className="font-sans text-xs text-ink-300 leading-relaxed">
                  {selectedEdge.explanation}
                </p>
              </div>
            </div>
          ) : (
            <div className="text-ink-400 text-[11px] leading-relaxed space-y-4">
              <p>
                Click any node or edge on the canvas to inspect forensic attributes, rule
                explanations, and expand 1-hop neighbors.
              </p>
              {graphState && (
                <div className="pt-3 border-t border-line-subtle space-y-1.5 text-ink-300">
                  <div className="flex justify-between">
                    <span className="text-ink-500">Nodes</span>
                    <span>{graphState.nodes.length}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-ink-500">Edges</span>
                    <span>{graphState.edges.length}</span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
