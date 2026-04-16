// src/content/config.ts
//
// Astro "Content Collections" are typed, validated folders of markdown/MDX files.
// This file defines the schema for every collection so TypeScript can verify your
// frontmatter at build time — typos or missing fields become compile errors,
// not silent runtime bugs.
//
// Starlight owns the 'docs' collection internally. We extend its schema with
// our own extra fields so each component docs page can also carry metadata
// used by the ComponentGrid on the home page.

import { defineCollection, z } from 'astro:content';
import { docsSchema } from '@astrojs/starlight/schema';

export const collections = {
  docs: defineCollection({
    schema: docsSchema({
      // docsSchema() already defines: title (required), description, sidebar, etc.
      // We extend it with fields that only make sense for component pages.
      extend: z.object({
        // What kind of project is this?
        //   service   — a running web application the user can open in the browser
        //   extension — a browser extension (no live URL; docs only)
        //   library   — an npm / pip / etc. library (docs + possibly npm link)
        //   cli       — a command-line tool (docs only, or link to release)
        componentType: z
          .enum(['service', 'extension', 'library', 'cli'])
          .optional(),

        // If componentType is 'service', this is the URL of the live application.
        // The ComponentGrid renders a "Launch →" button only when this is present.
        serviceUrl: z.string().url().optional(),

        // Short one-liner shown on the hub home page card. Falls back to
        // Starlight's built-in 'description' field if omitted.
        summary: z.string().optional(),
      }),
    }),
  }),
};
