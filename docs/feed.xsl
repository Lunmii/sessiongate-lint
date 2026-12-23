<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html" encoding="UTF-8" indent="yes" />
  <xsl:template match="/">
    <html lang="en">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title><xsl:value-of select="/rss/channel/title" /> (RSS)</title>
        <style>
          * { box-sizing: border-box; }
          body { margin: 0; background: #09090B; color: #FAFAFA; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; line-height: 1.6; }
          a { color: inherit; text-decoration: none; }
          .bar { border-bottom: 1px solid rgba(255,255,255,0.08); }
          .bar-inner { max-width: 760px; margin: 0 auto; padding: 16px 20px; display: flex; justify-content: space-between; align-items: center; font-size: 13px; color: #A1A1AA; }
          .brand { color: #fff; font-weight: 600; font-size: 15px; }
          .brand span { color: #10B981; }
          .links a { margin-left: 18px; }
          .links a:hover { color: #fff; }
          main { max-width: 760px; margin: 0 auto; padding: 40px 20px 64px; }
          h1 { font-size: 30px; letter-spacing: -0.02em; margin: 0 0 8px; }
          .sub { color: #A1A1AA; margin: 0 0 28px; }
          .callout { background: #111114; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 18px 20px; margin-bottom: 28px; font-size: 14px; color: #A1A1AA; }
          .callout strong { color: #E4E4E7; font-weight: 500; }
          .url { margin-top: 12px; padding: 10px 12px; background: #09090B; border: 1px solid rgba(255,255,255,0.1); border-radius: 6px; font-family: "JetBrains Mono", Consolas, monospace; font-size: 12.5px; color: #E4E4E7; word-break: break-all; user-select: all; }
          .item { display: block; background: #111114; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 20px; margin-bottom: 14px; }
          .item:hover { border-color: rgba(255,255,255,0.2); }
          .date { font-family: "JetBrains Mono", Consolas, monospace; font-size: 12px; color: #71717A; }
          .item h2 { font-size: 18px; margin: 6px 0 8px; letter-spacing: -0.01em; }
          .item p { margin: 0; font-size: 14px; color: #A1A1AA; }
          .more { display: inline-block; margin-top: 12px; font-size: 13px; color: #10B981; }
        </style>
      </head>
      <body>
        <div class="bar">
          <div class="bar-inner">
            <a class="brand" href="./index.html">Session<span>Gate</span></a>
            <div class="links">
              <a href="./blog.html">&#8592; Back to Engineering Research</a>
              <a href="./index.html">Home</a>
            </div>
          </div>
        </div>
        <main>
          <h1><xsl:value-of select="/rss/channel/title" /></h1>
          <p class="sub"><xsl:value-of select="/rss/channel/description" /></p>

          <div class="callout">
            <strong>This is an RSS feed.</strong> Copy the address below into Feedly, NetNewsWire, Inoreader, or any RSS reader to get new posts automatically. You can also just read the posts below.
            <div class="url">https://lunmii.github.io/sessiongate-lint/feed.xml</div>
          </div>

          <xsl:for-each select="/rss/channel/item">
            <a class="item">
              <xsl:attribute name="href"><xsl:value-of select="link" /></xsl:attribute>
              <div class="date"><xsl:value-of select="substring(pubDate, 1, 16)" /></div>
              <h2><xsl:value-of select="title" /></h2>
              <p><xsl:value-of select="description" /></p>
              <span class="more">Read article &#8594;</span>
            </a>
          </xsl:for-each>
        </main>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>
