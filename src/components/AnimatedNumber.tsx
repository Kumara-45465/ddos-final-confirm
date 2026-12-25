import React, { useEffect, useRef, useState } from 'react';
import { animate, useReducedMotion } from 'motion/react';

/** Counts smoothly to the numeric part of a value such as 1,234 or "97.8%". Other text is shown as is. */
export const AnimatedNumber: React.FC<{ value: string | number }> = ({ value }) => {
  const text = typeof value === 'number' ? value.toLocaleString() : value;
  const match = /^([^\d-]*)(-?[\d,]+(?:\.\d+)?)([^\d]*)$/.exec(text);
  const target = match ? Number(match[2].replace(/,/g, '')) : NaN;
  const reduce = useReducedMotion();
  const [current, setCurrent] = useState(0);
  const from = useRef(0);

  useEffect(() => {
    if (!Number.isFinite(target)) return;
    if (reduce) { from.current = target; setCurrent(target); return; }
    const controls = animate(from.current, target, {
      duration: 0.9,
      ease: [0.22, 1, 0.36, 1],
      onUpdate: (v) => { from.current = v; setCurrent(v); },
    });
    return () => controls.stop();
  }, [target, reduce]);

  if (!match || !Number.isFinite(target)) return <>{text}</>;
  const decimals = match[2].split('.')[1]?.length ?? 0;
  const shown = current.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
    useGrouping: match[2].includes(','),
  });
  return <>{match[1]}{shown}{match[3]}</>;
};
