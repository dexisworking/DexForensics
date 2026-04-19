/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Ensure that if the user deploys on a subdomain or base path, it works.
  // By default, standalone will be root.
};

module.exports = nextConfig;
