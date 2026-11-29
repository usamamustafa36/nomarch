"use client";

import { ReactNode } from "react";
import { motion } from "motion/react";
import SpotlightCard from "@/components/reactbits/SpotlightCard/SpotlightCard";

export default function RbCard({
  children,
  className = "",
  delay = 0,
  spotlightColor,
}: {
  children: ReactNode;
  className?: string;
  delay?: number;
  spotlightColor?: string;
}) {
  return (
    <motion.div
      className="rb-card-wrap"
      style={{ marginBottom: "1rem" }}
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, delay, ease: [0.22, 1, 0.36, 1] }}
    >
      <SpotlightCard className={className} spotlightColor={spotlightColor}>
        {children}
      </SpotlightCard>
    </motion.div>
  );
}
