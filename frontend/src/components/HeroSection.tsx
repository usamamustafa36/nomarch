"use client";

import { useRef, useEffect } from "react";
import { heroReveal } from "@/lib/animations";
import GradientText from "@/components/reactbits/GradientText/GradientText";

export default function HeroSection({
  title,
  subtitle,
  badge,
}: {
  title: string;
  subtitle: string;
  badge?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    heroReveal(ref.current);
  }, []);

  return (
    <div ref={ref} className="hero">
      {badge && (
        <span className="hero-badge" data-hero-item>
          {badge}
        </span>
      )}
      <h1 className="page-title" data-hero-item>
        <GradientText className="hero-title" animationSpeed={9} pauseOnHover>
          {title}
        </GradientText>
      </h1>
      <p className="hero-sub" data-hero-item>
        {subtitle}
      </p>
    </div>
  );
}
