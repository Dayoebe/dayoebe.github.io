# Client acquisition platform implementation report

Updated: 10 December 2026

## Initial audit

The repository is a static HTML/PWA site deployed from the GitHub Pages repository root. It uses shared CSS and small vanilla JavaScript modules, locally hosted fonts, generated project pages, a service worker, a web app manifest and PHP maintenance scripts. No framework migration was necessary.

Useful existing work was preserved: the editorial visual system, genuine portrait, project screenshots, pricing page, case studies, FormSubmit inquiry integration, PWA assets, canonical aliases and existing GA4 property. The main gaps were commercial positioning, no Water Spring evidence, no service-specific landing pages, public “planned” insight cards, incomplete sitemap generation, a redirect-only 404 and no consistent conversion-event instrumentation.

## Implemented changes

- Repositioned the homepage around Laravel/PHP engineering, custom business software, SaaS, APIs, AI integration and application rescue.
- Added Watersprings as the lead engineering case study using verified local repository evidence and a genuine screenshot captured from the running application.
- Expanded reusable case-study output with problem, objectives, role, architecture, challenges, features, outcome and evidence boundaries.
- Added six substantive commercial service pages with unique metadata, Service/FAQ/Breadcrumb schema, deliverables, project evidence and inquiry CTAs.
- Replaced public placeholder insight cards with three original technical articles carrying author, publication date, metadata, Article schema and internal links.
- Strengthened the inquiry form, added a honeypot, preserved FormSubmit and added direct email/WhatsApp fallbacks.
- Added GA4 conversion events for project CTAs, email, WhatsApp, case studies and inquiry submission. The existing measurement ID is configured in `assets/config.js`.
- Added a useful noindex 404 page, refreshed AI-readable guidance and bumped the service-worker cache.
- Converted project screenshots to WebP while retaining original files as recovery/source assets. The six converted screenshots total roughly 452 KB instead of roughly 2.4 MB in their PNG forms.

## New canonical pages

- `/work/watersprings-school-management/`
- `/services/laravel-development/`
- `/services/custom-software-development/`
- `/services/saas-development/`
- `/services/api-integration/`
- `/services/legacy-application-rescue/`
- `/services/software-agency-partnerships/`
- `/insights/building-reliable-school-management-systems/`
- `/insights/integrating-ai-into-existing-business-applications/`
- `/insights/modernising-legacy-laravel-applications/`

No valuable canonical page was removed. Homepage placeholder insight cards were consolidated into real published articles. Legacy alias routes remain available and point to their established canonical destinations.

## Technical SEO

The 23 canonical pages in `sitemap-pages.xml` now have a unique title, unique description, canonical URL, single H1 and valid JSON-LD. Public templates emit Person/WebSite identity schema plus page-specific BreadcrumbList, Service, FAQPage, CreativeWork or Article data. The sitemap generator now discovers work, service and insight families instead of maintaining a brittle partial list. `robots.txt`, image sitemap, sitemap index, `llms.txt`, `ai.txt`, language declarations, Open Graph and Twitter metadata remain in place.

## Keyword-to-page map

| Search intent | Primary page |
| --- | --- |
| Laravel developer, hire Laravel developer, remote Laravel developer | `/services/laravel-development/` |
| Custom business software development | `/services/custom-software-development/` |
| SaaS application development | `/services/saas-development/` |
| Laravel API integration, AI integration | `/services/api-integration/` |
| Laravel maintenance, legacy PHP modernisation | `/services/legacy-application-rescue/` |
| Laravel developer for software agencies, software development partner | `/services/software-agency-partnerships/` |
| School management software development | `/work/watersprings-school-management/` and its related insight |
| Laravel developer Nigeria | `/web-developer-nigeria/` |

## Quality and performance findings

Automated validation covers sitemap XML, manifest JSON, JavaScript syntax, PHP syntax, metadata uniqueness, canonical mapping, one-H1 structure, JSON-LD parsing and local links. Desktop (1440 px) and mobile (390 px) browser screenshots were visually reviewed. Representative pages and discovery files returned HTTP 200 locally. GitHub, Water Spring, Glow FM, Glow Health and Elites destinations returned HTTP 200; LinkedIn blocks automated requests with status 999 but remains a valid browser destination.

The site remains lightweight HTML/CSS/JavaScript with local fonts, explicit image dimensions, lazy loading below the fold, a prioritised portrait and reduced-motion support. WebP project assets materially reduce transfer size. A hosted Lighthouse/Core Web Vitals run remains necessary after deployment because local scores do not represent GitHub Pages network conditions or real-user data.

The final local mobile Lighthouse run scored Performance 94, Accessibility 95, Best Practices 100 and SEO 100, with 2.9 s LCP, 0.037 CLS, 0 ms total blocking time and no console errors. These are local lab results, not live Core Web Vitals or production proof.

## Manual configuration still required

1. Submit one real inquiry and approve FormSubmit's confirmation email if the destination has not previously been activated.
2. Confirm the GA4 property receives `project-inquiry`, `email`, `whatsapp`, `case-study` and `generate_lead` events after deployment; mark the appropriate events as conversions.
3. Add site verification tokens only after creating or selecting the corresponding Google Search Console and Bing Webmaster Tools properties.
4. Review availability wording and project pricing whenever commercial circumstances change.
5. Validate live provider, form-delivery and analytics acceptance after deployment; local QA cannot prove those external systems.

## Search Console and Bing setup

1. In Google Search Console, create a URL-prefix property for `https://dayoebe.github.io/` (or use the existing property).
2. Choose the HTML-tag verification method and add the supplied token as a `<meta name="google-site-verification">` tag in the shared head generator and homepage. Do not invent a token.
3. After deployment, use URL Inspection on the homepage, Water Spring case study and Laravel service page.
4. Submit `https://dayoebe.github.io/sitemap.xml` under Sitemaps and monitor indexing, enhancements and Core Web Vitals.
5. In Bing Webmaster Tools, import the verified Search Console property or add Bing's supplied meta token, then submit the same sitemap URL.

## Build and deployment

Run `php tools/build-pages.php`, `php tools/generate-sitemaps.php` and `php tools/validate-site.php`, then review `git diff`. Commit and push to the repository's publishing branch (`main` in the current checkout). GitHub Pages serves the static root; no server-side build or secret is required. Confirm the Pages workflow/deployment succeeds and repeat representative live URL, form and analytics checks.
