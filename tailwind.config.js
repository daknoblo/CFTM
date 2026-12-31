/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./internal/web/**/*.templ",
    "./internal/web/**/*.go",
    "./internal/web/assets/static/app.js",
  ],
  theme: {
    extend: {},
  },
  plugins: [],
};
