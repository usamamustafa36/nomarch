"use client";

import Link from "next/link";
import StarBorder from "@/components/reactbits/StarBorder/StarBorder";

type RbButtonProps = {
  children: React.ReactNode;
  href?: string;
  onClick?: () => void;
  type?: "button" | "submit";
  disabled?: boolean;
  variant?: "primary" | "secondary";
  size?: "default" | "small";
  className?: string;
  color?: string;
  speed?: string;
};

export default function RbButton({
  children,
  href,
  onClick,
  type = "button",
  disabled,
  variant = "primary",
  size = "default",
  className = "",
  color,
  speed,
}: RbButtonProps) {
  const classes = [
    variant === "secondary" ? "secondary" : "",
    size === "small" ? "small" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  const starColor =
    color ||
    (variant === "secondary" ? "#8ec5ff" : "#ffffff");
  const starSpeed = speed || (variant === "primary" ? "4s" : "6s");

  if (href) {
    return (
      <StarBorder
        as={Link}
        href={href}
        className={classes}
        color={starColor}
        speed={starSpeed}
        thickness={2}
      >
        {children}
      </StarBorder>
    );
  }

  return (
    <StarBorder
      as="button"
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={classes}
      color={starColor}
      speed={starSpeed}
      thickness={2}
    >
      {children}
    </StarBorder>
  );
}
