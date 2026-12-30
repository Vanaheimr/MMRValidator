import { MmrPosition } from "@vanaheimr/mmr/browser";
import { shortHex } from "./bytes.js";

export interface MountainNodeVisual {
  readonly pos: number;
  readonly height: number;
  readonly x: number;
  readonly y: number;
  readonly isPeak: boolean;
  readonly isLeaf: boolean;
  readonly isTargetLeaf: boolean;
  readonly isProofSibling: boolean;
  readonly leftChild?: number;
  readonly rightChild?: number;
  readonly hashHex?: string;
}

export interface MountainLayout {
  readonly width: number;
  readonly height: number;
  readonly nodes: MountainNodeVisual[];
  readonly peaks: number[];
  readonly edges: Array<{ from: MountainNodeVisual; to: MountainNodeVisual }>;
}

/**
 * Computes a clean 2D mountain layout for any valid MMR of size `mmrSize` (capped at 127 nodes for visual clarity).
 */
export function computeMountainLayout(options: {
  mmrSize: number;
  targetLeafPos?: number;
  proofSiblings?: Set<number>;
  nodeHashes?: Map<number, string>;
}): MountainLayout {
  const { mmrSize, targetLeafPos, proofSiblings, nodeHashes } = options;
  if (mmrSize <= 0) {
    return { width: 420, height: 110, nodes: [], peaks: [], edges: [] };
  }

  const displaySize = Math.min(mmrSize, 63);
  const peaks = MmrPosition.peaks(BigInt(mmrSize)).map(Number);
  const peakSet = new Set(peaks);

  const leafSpacing = 44;
  const levelHeight = 48;
  const padX = 32;
  const padY = 28;

  // Determine max height among displayed nodes
  let maxHeight = 0;
  for (let p = 1; p <= displaySize; p++) {
    const h = MmrPosition.height(BigInt(p));
    if (h > maxHeight) maxHeight = h;
  }

  // Assign X coordinates bottom-up: leaves get sequential slots, parents sit midway between children
  const xByPos = new Map<number, number>();
  let nextLeafX = padX;
  const childrenMap = new Map<number, [number, number]>();

  for (let p = 1; p <= displaySize; p++) {
    const h = MmrPosition.height(BigInt(p));
    if (h === 0) {
      xByPos.set(p, nextLeafX);
      nextLeafX += leafSpacing;
    } else {
      const right = p - 1;
      const left = p - (1 << h);
      childrenMap.set(p, [left, right]);
      const lx = xByPos.get(left) ?? nextLeafX;
      const rx = xByPos.get(right) ?? nextLeafX;
      xByPos.set(p, (lx + rx) / 2);
    }
  }

  const totalWidth = Math.max(420, nextLeafX + padX - leafSpacing / 2);
  const totalHeight = Math.max(120, padY * 2 + maxHeight * levelHeight + 28);

  const nodeMap = new Map<number, MountainNodeVisual>();
  const nodes: MountainNodeVisual[] = [];

  for (let p = 1; p <= displaySize; p++) {
    const h = MmrPosition.height(BigInt(p));
    const ch = childrenMap.get(p);
    const node: MountainNodeVisual = {
      pos: p,
      height: h,
      x: xByPos.get(p) ?? padX,
      y: totalHeight - padY - h * levelHeight,
      isPeak: peakSet.has(p),
      isLeaf: h === 0,
      isTargetLeaf: targetLeafPos === p,
      isProofSibling: proofSiblings?.has(p) ?? false,
      leftChild: ch?.[0],
      rightChild: ch?.[1],
      hashHex: nodeHashes?.get(p),
    };
    nodes.push(node);
    nodeMap.set(p, node);
  }

  const edges: Array<{ from: MountainNodeVisual; to: MountainNodeVisual }> = [];
  for (const n of nodes) {
    if (n.leftChild !== undefined) {
      const l = nodeMap.get(n.leftChild);
      if (l) edges.push({ from: n, to: l });
    }
    if (n.rightChild !== undefined) {
      const r = nodeMap.get(n.rightChild);
      if (r) edges.push({ from: n, to: r });
    }
  }

  return { width: totalWidth, height: totalHeight, nodes, peaks, edges };
}

/**
 * Computes the set of sibling positions walked during an inclusion proof for `leafPosition` in an MMR of `mmrSize`.
 */
export function computeInclusionSiblingPositions(leafPosition: number, mmrSize: number): Set<number> {
  const siblings = new Set<number>();
  if (leafPosition < 1 || mmrSize < leafPosition) return siblings;
  const peakSet = new Set(MmrPosition.peaks(BigInt(mmrSize)).map(Number));

  let cur = BigInt(leafPosition);
  while (!peakSet.has(Number(cur))) {
    const h = MmrPosition.height(cur);
    const { siblingPos, isLeftChild } = MmrPosition.sibling(cur, h);
    siblings.add(Number(siblingPos));
    const parent = MmrPosition.parent(cur, h, isLeftChild);
    if (Number(parent) > mmrSize) break;
    cur = parent;
  }
  return siblings;
}

/**
 * Renders an accessible interactive SVG for an MMR mountain or proof.
 */
export function renderMountainSvg(options: {
  mmrSize: number;
  targetLeafPos?: number;
  proofSiblings?: Set<number>;
  nodeHashes?: Map<number, string>;
  selectedPos?: number;
  labels: { peak: string; leaf: string; internal: string; sibling: string };
}): string {
  const layout = computeMountainLayout(options);
  if (layout.nodes.length === 0) {
    return `<svg class="mmr-svg" viewBox="0 0 420 90" role="img" aria-label="Empty MMR">
      <text x="210" y="50" text-anchor="middle" class="svg-muted">Empty MMR (size = 0)</text>
    </svg>`;
  }

  const edgeSvg = layout.edges
    .map(
      (e) =>
        `<line x1="${e.from.x}" y1="${e.from.y}" x2="${e.to.x}" y2="${e.to.y}" class="svg-edge" />`,
    )
    .join("");

  // Draw peak bagging dashed arrows right-to-left between peaks
  const peakNodes = layout.peaks
    .map((p) => layout.nodes.find((n) => n.pos === p))
    .filter((n): n is MountainNodeVisual => Boolean(n));
  let bagSvg = "";
  for (let i = peakNodes.length - 1; i >= 1; i--) {
    const right = peakNodes[i]!;
    const left = peakNodes[i - 1]!;
    const midX = (left.x + right.x) / 2;
    const midY = Math.min(left.y, right.y) - 18;
    bagSvg += `<path d="M ${right.x} ${right.y - 14} Q ${midX} ${midY} ${left.x} ${left.y - 14}" class="svg-bag-arc" />`;
  }

  const nodeSvg = layout.nodes
    .map((n) => {
      const classes = ["svg-node"];
      if (n.isTargetLeaf) classes.push("svg-node-target");
      else if (n.isProofSibling) classes.push("svg-node-sibling");
      else if (n.isPeak) classes.push("svg-node-peak");
      else if (n.isLeaf) classes.push("svg-node-leaf");
      else classes.push("svg-node-internal");
      if (options.selectedPos === n.pos) classes.push("svg-node-selected");

      const roleLabel = n.isPeak
        ? options.labels.peak
        : n.isProofSibling
          ? options.labels.sibling
          : n.isLeaf
            ? options.labels.leaf
            : options.labels.internal;
      const hashLine = n.hashHex ? ` — ${shortHex(n.hashHex, 10, 6)}` : "";
      const title = `pos #${n.pos} (h=${n.height}, ${roleLabel})${hashLine}`;

      return `<g class="${classes.join(" ")}" data-pos="${n.pos}" tabindex="0" role="button" aria-label="${title}">
        <title>${title}</title>
        <circle cx="${n.x}" cy="${n.y}" r="14" />
        <text x="${n.x}" y="${n.y + 4}" text-anchor="middle">${n.pos}</text>
      </g>`;
    })
    .join("");

  const truncNote =
    options.mmrSize > 63
      ? `<text x="${layout.width / 2}" y="16" text-anchor="middle" class="svg-muted">Showing first 63 of ${options.mmrSize} nodes</text>`
      : "";

  return `<svg class="mmr-svg" viewBox="0 0 ${layout.width} ${layout.height}" role="img" aria-label="Merkle Mountain Range visualization (size ${options.mmrSize})">
    ${truncNote}
    <g class="svg-edges">${edgeSvg}</g>
    <g class="svg-bag">${bagSvg}</g>
    <g class="svg-nodes">${nodeSvg}</g>
  </svg>`;
}
