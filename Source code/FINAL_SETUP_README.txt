AE EXPORTS — FINAL WEBSITE + ADMIN + API PACKAGE

Included:
- Full public website pages and assets
- Admin dashboard with Settings > Social Media Links
- API Worker source (AE_EXPORTS_API_Worker.js)
- Logo-based favicon files
- SEO metadata, canonical URLs, Open Graph/Twitter metadata
- robots.txt and sitemap.xml

IMPORTANT:
1. Keep your existing Cloudflare D1 database and DB binding named DB.
2. Do NOT reset or recreate the database.
3. Deploy AE_EXPORTS_API_Worker.js to the existing API Worker (api-3283) after reviewing Worker settings/secrets.
4. Keep the existing environment variables/secrets and D1 binding exactly as currently configured.
5. Upload the contents of this folder to the existing Static Worker/site assets (restless-morning-2bba).
6. Do not deploy the API Worker source to the static website.
7. Admin login/password/OTP flow is preserved in the supplied dashboard and API source.
8. Product hard-delete now falls back to safely unpublishing a product if another record (such as an order) references it. Related records are preserved.

SEO note:
Search engine indexing is not instant. Submit https://aeexports.com/sitemap.xml in Google Search Console after deployment.

No deployment to Cloudflare has been performed by preparing this package.


PHOTO GALLERY UPLOAD UPDATE
The API Worker now supports direct computer uploads using the GALLERY_BUCKET R2 binding. The bucket public development URL shown in the Cloudflare dashboard is used for displaying uploaded images. Keep the GALLERY_BUCKET binding on the API Worker. Optional Worker variable GALLERY_PUBLIC_BASE_URL can override the public R2 base URL. Admin Gallery accepts JPG, PNG and WebP up to 8 MB each (40 photos maximum).
