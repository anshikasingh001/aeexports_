AE EXPORTS — ADMIN PANEL / LIVE DEPLOYMENT PACKAGE

WHAT IS INCLUDED
- Refreshed responsive Admin Dashboard UI.
- Existing secure login/session/OTP flow retained.
- Products: list, add, edit, unpublish, and permanent delete.
- Categories and inventory management.
- Social Media Links panel (Facebook, Instagram, LinkedIn, YouTube, X, Pinterest).
- Social links are stored in Cloudflare D1 and applied to the public website header/footer.
- Public product API continues to return catalogue details only; no product prices are exposed publicly.

IMPORTANT LIVE SCOPE
- Products, categories, inventory, enquiries, customers, dashboard counts, and social links use the API/D1 backend.
- Payment records and visitor records in this version remain browser-local previews.
- Orders have a dashboard count, but no full order-management API/UI workflow is included.
- Do not treat local payment or visitor rows as verified business records.

DEPLOYMENT ORDER
1. Run cloudflare-api/SOCIAL_LINKS_MIGRATION.sql once on the existing ae-exports-db D1 database.
2. Deploy cloudflare-api/AE_EXPORTS_API_Worker_UPDATED.js to the existing API Worker (api-3283). Keep the existing DB binding named DB and existing secrets/variables.
3. Deploy the contents of the website folder (not the cloudflare-api folder) to the existing public website/static Worker.
4. Test https://api.aeexports.com/api/health and https://aeexports.com/admin/.

DO NOT
- Do not create a new database.
- Do not change the existing admin username/password/OTP configuration.
- Do not paste the API Worker source into the public static website Worker.
- Do not upload the SQL migration as a website asset. Run it in D1 once.

After deployment, log in to /admin/, open Settings → Social media links, enter the real profile URLs, and press Save social links.
