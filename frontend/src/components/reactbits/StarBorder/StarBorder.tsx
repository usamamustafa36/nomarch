import React from "react";
import "./StarBorder.css";

type StarBorderProps<T extends React.ElementType> = React.ComponentPropsWithoutRef<T> & {
  as?: T;
  className?: string;
  children?: React.ReactNode;
  color?: string;
  speed?: React.CSSProperties["animationDuration"];
  thickness?: number;
};

export default function StarBorder<T extends React.ElementType = "button">({
  as,
  className = "",
  color = "white",
  speed = "5s",
  thickness = 2,
  children,
  ...rest
}: StarBorderProps<T>) {
  const Component = as || "button";

  const gradientStyle = {
    background: `radial-gradient(circle, ${color}, transparent 12%)`,
    animationDuration: speed,
  };

  return (
    <Component
      className={`star-border-container ${className}`}
      {...(rest as object)}
      style={{
        padding: `${thickness}px 0`,
        ...(rest as { style?: React.CSSProperties }).style,
      }}
    >
      <div className="border-gradient-bottom" style={gradientStyle} />
      <div className="border-gradient-top" style={gradientStyle} />
      <div className="inner-content">{children}</div>
    </Component>
  );
}
