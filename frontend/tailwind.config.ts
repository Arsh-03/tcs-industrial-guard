import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#F7F8FA",
        surface: "#FFFFFF",
        border: "#E2E6EC",
        ink: {
          primary: "#12161F",
          secondary: "#5B6475",
        },
        accent: {
          cobalt: "#1D4ED8",
          "cobalt-hover": "#1E40AF",
          teal: "#0F766E",
          amber: "#B45309",
          crimson: "#B91C1C",
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
