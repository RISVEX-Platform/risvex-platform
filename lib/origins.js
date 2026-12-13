export const siteOrigins=new Set(['https://risvex.io','https://www.risvex.io','https://user.risvex.io','https://app.risvex.io','https://support.risvex.io',...(process.env.NODE_ENV==='test'?['http://localhost']:[])]);
export const allowedOrigin=value=>siteOrigins.has(value);
export const accountOrigin=process.env.NODE_ENV==='test'?(process.env.APP_URL||'http://localhost'):'https://user.risvex.io';
export const workspaceURL=process.env.NODE_ENV==='test'?'/workspace/':'https://app.risvex.io/';
