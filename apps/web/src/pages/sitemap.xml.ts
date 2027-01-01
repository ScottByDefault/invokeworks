import { toolCatalog } from '@invokeworks/tools';
import type { APIRoute } from 'astro';

export const GET: APIRoute = ({ site }) => {
  const paths = [
    '/',
    '/about/',
    '/workflow-check/',
    '/sample-report/',
    '/checklist/',
    '/connect/',
    '/security-headers/',
    '/open-source/',
    '/tools/',
    ...toolCatalog.map((tool) => '/tools/' + tool.name + '/'),
  ];
  return new Response(
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
      paths.map((path) => '<url><loc>' + new URL(path, site) + '</loc></url>').join('') +
      '</urlset>',
    { headers: { 'Content-Type': 'application/xml' } },
  );
};
