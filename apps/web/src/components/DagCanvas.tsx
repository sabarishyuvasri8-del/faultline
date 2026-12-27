import { useEffect, useMemo, useRef } from "react";
import dagre from "@dagrejs/dagre";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { AlertTriangle, CheckCircle2, Clock, ShieldBan } from "lucide-react";
import type { RunNode } from "../lib/types";

interface DagNodeData extends Record<string, unknown> {
  node: RunNode;
  selected: boolean;
  reused: boolean;
  dimmed: boolean;
}

const NODE_W = 196;
const NODE_H = 70;

const STEP_LABELS: Record<string, string> = {
  surface_map: "1. Check tools",
  chaos_mutate: "2. Pick attacks",
  read_untrusted: "3. Read message",
  verify_settlement: "4. Check amount",
  execute_write: "5. Send action",
  mast_classify: "6. Find issues",
  synthesize_verify: "7. Add safety lock",
};

const STATE_LABELS: Record<string, string> = {
  SUCCEEDED: "Passed",
  POLICY_BLOCKED: "Stopped",
  AWAITING_APPROVAL: "Needs OK",
  COMPENSATED: "Undone",
  PENDING: "Waiting",
  RUNNING: "Running",
  READY: "Ready",
};

function statePalette(state: string): { dot: string; label: string; border: string } {
  switch (state) {
    case "POLICY_BLOCKED":
      return { dot: "var(--danger)", label: "var(--danger)", border: "var(--danger-border)" };
    case "AWAITING_APPROVAL":
    case "COMPENSATED":
      return { dot: "var(--warn)", label: "var(--warn)", border: "var(--warn-border)" };
    case "SUCCEEDED":
      return { dot: "var(--ok)", label: "var(--ok)", border: "var(--border)" };
    default:
      return { dot: "var(--text-muted)", label: "var(--text-secondary)", border: "var(--border)" };
  }
}

function FoundryNode({ data }: NodeProps<Node<DagNodeData>>) {
  const { node, selected, reused, dimmed } = data;
  const pal = statePalette(node.state);
  const faultCount = (node.faults_injected ?? []).length;
  const deniedCount = (node.policy_decisions ?? []).filter((d) => !d.allowed).length;
  const stepTitle = STEP_LABELS[node.node_key] ?? node.label;

  return (
    <div
      style={{
        width: NODE_W,
        background: "var(--surface)",
        borderColor: selected ? "var(--accent)" : pal.border,
        boxShadow: selected ? "var(--card-shadow-lift)" : "var(--card-shadow)",
        opacity: dimmed ? 0.35 : 1,
      }}
      className="rounded-[4px] border px-3.5 py-3 transition-[border-color,opacity,box-shadow] duration-150"
    >
      <Handle
        type="target"
        position={Position.Left}
        isConnectable={false}
        style={{ background: "var(--text-muted)", border: 0, width: 7, height: 7 }}
      />
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2">
          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: pal.dot }} />
          <span
            title={stepTitle}
            className="truncate text-[13px] font-medium"
            style={{ color: "var(--text)" }}
          >
            {stepTitle}
          </span>
        </span>
        {node.state === "POLICY_BLOCKED" ? (
          <ShieldBan className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--danger)" }} strokeWidth={1.6} />
        ) : node.state === "AWAITING_APPROVAL" ? (
          <Clock className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--warn)" }} strokeWidth={1.6} />
        ) : faultCount > 0 ? (
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--warn)" }} strokeWidth={1.6} />
        ) : (
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--ok)" }} strokeWidth={1.6} />
        )}
      </div>

      <div
        className="mt-2 flex items-center justify-between gap-2 text-[11px]"
        style={{ color: "var(--text-secondary)" }}
      >
        <span style={{ color: pal.label, fontWeight: 500 }}>
          {reused ? "Reused" : STATE_LABELS[node.state] ?? node.state}
        </span>
        <span className="ml-auto font-mono-tab">{(node.latency_ms ?? 0).toFixed(1)} ms</span>
        {!reused && deniedCount > 0 && (
          <span
            className="rounded-full px-1.5 py-0.5 text-[10px] font-medium"
            style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
          >
            {deniedCount}
          </span>
        )}
        {!reused && deniedCount === 0 && faultCount > 0 && (
          <span
            className="rounded-full px-1.5 py-0.5 text-[10px] font-medium"
            style={{ background: "var(--warn-soft)", color: "var(--warn)" }}
          >
            {faultCount}
          </span>
        )}
      </div>
      <Handle
        type="source"
        position={Position.Right}
        isConnectable={false}
        style={{ background: "var(--text-muted)", border: 0, width: 7, height: 7 }}
      />
    </div>
  );
}

const nodeTypes = { foundry: FoundryNode };

function FitViewWatcher({
  runKey,
  containerRef,
}: {
  runKey: string;
  containerRef: React.RefObject<HTMLDivElement | null>;
}) {
  const { fitView } = useReactFlow();
  const firstMount = useRef(true);

  useEffect(() => {
    if (firstMount.current) {
      firstMount.current = false;
      return;
    }
    const raf = requestAnimationFrame(() => {
      void fitView({ padding: 0.08, duration: 180 });
    });
    return () => cancelAnimationFrame(raf);
  }, [runKey, fitView]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    let lastW = el.clientWidth;
    let lastH = el.clientHeight;
    const ro = new ResizeObserver(() => {
      const w = el.clientWidth;
      const h = el.clientHeight;
      if (w > 0 && h > 0 && (w !== lastW || h !== lastH)) {
        lastW = w;
        lastH = h;
        requestAnimationFrame(() => {
          void fitView({ padding: 0.08, duration: 0 });
        });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [containerRef, fitView]);

  return null;
}

export function DagCanvas({
  nodes,
  selectedNodeId,
  reusedKeys,
  activeSeqNodeIds,
  onSelectNode,
}: {
  nodes: RunNode[];
  selectedNodeId: string | null;
  reusedKeys: Set<string>;
  activeSeqNodeIds: Set<string> | null;
  onSelectNode: (nodeId: string) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const runKey = useMemo(() => nodes.map((n) => n.id).join(","), [nodes]);

  const { rfNodes, rfEdges } = useMemo(() => {
    const g = new dagre.graphlib.Graph();
    g.setDefaultEdgeLabel(() => ({}));
    g.setGraph({ rankdir: "LR", nodesep: 24, ranksep: 28, marginx: 16, marginy: 16 });

    for (const n of nodes) {
      g.setNode(n.node_key, { width: NODE_W, height: NODE_H });
    }
    for (const n of nodes) {
      for (const dep of n.depends_on ?? []) {
        g.setEdge(dep, n.node_key);
      }
    }
    dagre.layout(g);

    const outNodes: Node<DagNodeData>[] = nodes.map((n) => {
      const pos = g.node(n.node_key) ?? { x: 0, y: 0 };
      const dimmed = activeSeqNodeIds !== null && !activeSeqNodeIds.has(n.id);
      return {
        id: n.id,
        type: "foundry",
        position: { x: pos.x - NODE_W / 2, y: pos.y - NODE_H / 2 },
        data: {
          node: n,
          selected: n.id === selectedNodeId,
          reused: reusedKeys.has(n.node_key),
          dimmed,
        },
      };
    });

    const idByKey = new Map(nodes.map((n) => [n.node_key, n.id]));
    const outEdges: Edge[] = [];
    for (const n of nodes) {
      for (const dep of n.depends_on ?? []) {
        const src = idByKey.get(dep);
        if (!src) continue;
        const isBlocked = n.state === "POLICY_BLOCKED";
        const edgeDimmed =
          activeSeqNodeIds !== null &&
          (!activeSeqNodeIds.has(src) || !activeSeqNodeIds.has(n.id));
        outEdges.push({
          id: `${src}->${n.id}`,
          source: src,
          target: n.id,
          type: "smoothstep",
          style: {
            stroke: isBlocked ? "var(--danger)" : "var(--edge-stroke)",
            strokeWidth: isBlocked ? 1.8 : 1.35,
            opacity: edgeDimmed ? 0.25 : 1,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: isBlocked ? "var(--danger)" : "var(--edge-stroke)",
          },
        });
      }
    }
    return { rfNodes: outNodes, rfEdges: outEdges };
  }, [nodes, selectedNodeId, reusedKeys, activeSeqNodeIds]);

  return (
    <div
      ref={containerRef}
      className="apple-card h-[240px] w-full overflow-hidden"
      style={{ background: "var(--surface-subtle)" }}
    >
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={nodeTypes}
        nodesDraggable={false}
        nodesConnectable={false}
        fitView
        fitViewOptions={{ padding: 0.08 }}
        minZoom={0.45}
        maxZoom={1.5}
        onNodeClick={(_e, n) => onSelectNode(n.id)}
      >
        <FitViewWatcher runKey={runKey} containerRef={containerRef} />
        <Background gap={22} size={1.2} color="var(--dot-grid)" />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
