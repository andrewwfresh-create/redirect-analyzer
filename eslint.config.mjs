import pluginSecurity from "eslint-plugin-security";
import globals from "globals";

export default [
  {
    files: ["web/static/**/*.js"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: {
        ...globals.browser,
      },
    },
    plugins: {
      security: pluginSecurity,
    },
    rules: {
      ...pluginSecurity.configs.recommended.rules,
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
      "no-restricted-properties": [
        "error",
        {
          property: "innerHTML",
          message: "Use textContent or safe DOM APIs instead of innerHTML to prevent DOM XSS (CWE-79).",
        },
        {
          property: "outerHTML",
          message: "Use safe DOM APIs instead of outerHTML to prevent DOM XSS (CWE-79).",
        },
      ],
    },
  },
];
