// WebMCP moved from navigator to document during browser trials.
(() => {
  const context = typeof document.modelContext?.registerTool === 'function'
    ? document.modelContext : navigator.modelContext;
  if (typeof context?.registerTool !== 'function') return;

  const registration = context.registerTool({
    name: 'get_risvex_guide',
    description: 'Read the RISVEX public guide, including product, catalog, support and policy links.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true },
    async execute() {
      const response = await fetch('/llms.txt', { credentials: 'omit' });
      if (!response.ok) throw new Error('The RISVEX guide could not be loaded.');
      return response.text();
    }
  });
  if (registration) context.waitForToolsUntil?.(registration);
})();
