"use client";

import { useEffect, useState } from "react";
import Prism from "@/components/reactbits/Prism/Prism";

// The prism is a WebGL effect. On browsers/VMs that can't create a WebGL context
// (GPU disabled, headless, hardware accel off) `new Renderer()` throws — which
// would otherwise crash the whole app. Probe for support first and fall back to
// the static CSS overlay so the UI always renders.
function webglAvailable(): boolean {
  try {
    const c = document.createElement("canvas");
    return !!(
      c.getContext("webgl2") ||
      c.getContext("webgl") ||
      c.getContext("experimental-webgl")
    );
  } catch {
    return false;
  }
}

export default function PrismBackground() {
  const [ok, setOk] = useState(false);
  useEffect(() => setOk(webglAvailable()), []);

  return (
    <div className="prism-bg" aria-hidden>
      {ok && (
        <Prism
          animationType="rotate"
          transparent
          hueShift={0.55}
          glow={1.1}
          scale={3.4}
          timeScale={0.35}
          noise={0.25}
          bloom={1.15}
          colorFrequency={1.1}
          suspendWhenOffscreen={false}
        />
      )}
      <div className="prism-overlay" />
    </div>
  );
}
