import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        panel: "#101413",
        ink: "#e7eee9",
        muted: "#8fa39a",
        line: "#26332e",
        allow: "#7edc9c",
        deny: "#ff6b5f",
        warn: "#ffd166",
        scan: "#70a9ff"
      },
      fontFamily: {
        sans: ["var(--font-body)", "serif"],
        mono: ["var(--font-mono)", "monospace"]
      },
      boxShadow: {
        console: "0 22px 80px rgba(0, 0, 0, 0.35)"
      }
    }
  },
  plugins: []
};

export default config;

