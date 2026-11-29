"use client";

import gsap from "gsap";
import { useGSAP } from "@gsap/react";

if (typeof window !== "undefined") {
  gsap.registerPlugin(useGSAP);
}

export { gsap, useGSAP };

export function heroReveal(
  container: HTMLElement | null,
  selector = "[data-hero-item]"
) {
  if (!container) return;
  const items = container.querySelectorAll(selector);
  gsap.fromTo(
    items,
    { opacity: 0, y: 28, filter: "blur(6px)" },
    {
      opacity: 1,
      y: 0,
      filter: "blur(0px)",
      duration: 0.7,
      stagger: 0.08,
      ease: "power3.out",
    }
  );
}

export function pulseGlow(el: HTMLElement | null) {
  if (!el) return;
  gsap.to(el, {
    boxShadow:
      "0 0 0 1px rgba(108,182,255,0.35), 0 0 32px rgba(37,99,235,0.25)",
    duration: 1.2,
    repeat: -1,
    yoyo: true,
    ease: "sine.inOut",
  });
}
