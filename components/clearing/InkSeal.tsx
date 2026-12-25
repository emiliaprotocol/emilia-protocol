'use client';
// SPDX-License-Identifier: Apache-2.0
// The seal as fine print: many thin lines of ink, drawn here so the page does not have to carry them.

import { useEffect, useRef } from 'react';
import { sealPaths } from '@/lib/clearing/seal';

export default function InkSeal({ address, lines = 56, className }: { address: string; lines?: number; className?: string }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const paper = canvas.current;
    const ink = paper?.getContext('2d');
    if (!paper || !ink) return undefined;
    const paths = sealPaths(address, lines).map((d) => new Path2D(d));
    const draw = () => {
      const size = Math.round(paper.clientWidth * Math.min(window.devicePixelRatio || 1, 2));
      if (!size || paper.width === size) return;
      paper.width = size; paper.height = size;
      ink.setTransform(size / 200, 0, 0, size / 200, size / 2, size / 2);
      ink.strokeStyle = getComputedStyle(paper).color;
      ink.lineWidth = Math.max(0.28, 170 / size);
      for (const path of paths) ink.stroke(path);
    };
    const watch = new ResizeObserver(draw);
    watch.observe(paper);
    return () => watch.disconnect();
  }, [address, lines]);
  return <canvas ref={canvas} className={className} aria-hidden="true" />;
}
