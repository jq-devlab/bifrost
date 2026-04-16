// astro.config.mjs
//
// Astro is the build framework; Starlight is a documentation theme/plugin built
// on top of Astro. Think of it like: Astro does the heavy lifting (routing,
// bundling, SSG), while Starlight provides the navigation shell, sidebar,
// search, dark mode, and MDX rendering that docs sites need out of the box.

import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  integrations: [
    starlight({
      title: 'Bifrost',
      description: 'Unified navigation hub for all your projects',

      // The sidebar is what users see in the left panel.
      // 'autogenerate' means Starlight reads the filesystem and builds sidebar
      // entries automatically from the MDX files in each directory.
      // Order within a directory is controlled by the 'sidebar.order' frontmatter
      // field on each MDX file.
      sidebar: [
        // A plain link item — no group, just a direct route.
        { label: 'Home', link: '/' },
        {
          label: 'Bifrost Docs',
          // autogenerate scans src/content/docs/bifrost/ and creates entries
          // for every .md / .mdx file it finds there.
          autogenerate: { directory: 'bifrost' },
        },
        {
          label: 'Components',
          autogenerate: { directory: 'components' },
        },
      ],

      // Social links render as icon buttons in the top-right of the header.
      social: {
        github: 'https://github.com/jq-devlab/bifrost',
      },

      // Custom CSS lets us override Starlight's CSS custom properties (variables)
      // to match our own brand colours without forking the theme.
      customCss: ['./src/styles/custom.css'],
    }),
  ],
});
