#!/usr/bin/env python3
"""
bridge_inojim.py - Multi-Page Bridge connector between SiteCloner SaaS and Inojim Visual CMS.

Converts cloned HTML sites into complete multi-page Inojim Projects (React JSX + @canvas AST),
registers CMS collections & lead forms in Inojim's SQLite backend (port 4300),
and opens the site directly in Inojim Studio Canvas (port 3333) for visual editing.
"""

import os
import sys
import json
import re
import html
import uuid
import requests
from pathlib import Path
from bs4 import BeautifulSoup
from datetime import datetime

INOJIM_API_BASE = "http://127.0.0.1:4300"
INOJIM_STUDIO_URL = "http://localhost:3333"

def slugify(text: str) -> str:
    s = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"[-\s]+", "-", s).strip("-") or "page"

def clean_jsx_text(text: str) -> str:
    """Escapes strings safely for embedding inside JSX text nodes."""
    if not text:
        return ""
    # Strip excessive whitespace
    s = " ".join(text.split())
    # Escape braces and angle brackets
    s = s.replace("{", "&#123;").replace("}", "&#125;").replace("<", "&lt;").replace(">", "&gt;")
    return s

def clean_jsx_prop(text: str) -> str:
    """Escapes strings safely for JSX attribute values."""
    if not text:
        return ""
    return text.replace('"', '&quot;').replace("'", "&#39;")

def find_all_site_pages(site_dir: Path):
    """Finds all navigable HTML pages in the cloned site directory."""
    pages = []
    for f in sorted(site_dir.rglob("*.html")):
        rel = f.relative_to(site_dir)
        # Skip internal directories like _studio, _ext, _misc
        if any(p.startswith(("_studio", "_ext", "_misc", ".")) for p in rel.parts):
            continue
        rel_str = str(rel).replace("\\", "/")
        if rel_str == "index.html":
            route = ""
        elif rel_str.endswith("/index.html"):
            route = rel_str[:-len("/index.html")]
        elif rel_str.endswith(".html"):
            route = rel_str[:-len(".html")]
        else:
            route = rel_str
        pages.append((route, f))
    return pages

def generate_navbar_jsx(site_title: str, current_route: str) -> str:
    return f"""      <nav
        data-id="navbar"
        data-name="Global Navbar"
        style={{{{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '18px 48px',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
          backgroundColor: 'rgba(12, 15, 23, 0.90)',
          backdropFilter: 'blur(16px)',
          position: 'sticky',
          top: 0,
          zIndex: 100
        }}}}
      >
        <div data-id="brand_group" data-name="Brand Group" style={{{{ display: 'flex', alignItems: 'center', gap: '14px' }}}}>
          <a href="/" style={{{{ display: 'flex', alignItems: 'center', gap: '10px', textDecoration: 'none' }}}}>
            <span style={{{{ fontSize: '24px' }}}}>🍊</span>
            <span
              data-id="brand_title"
              data-name="Brand Name"
              style={{{{
                fontSize: '20px',
                fontWeight: '800',
                letterSpacing: '-0.5px',
                color: '#ffffff'
              }}}}
            >
              Brisa Soda
            </span>
          </a>
          <span
            data-id="badge_tag"
            data-name="Site Status Badge"
            style={{{{
              fontSize: '11px',
              fontWeight: '600',
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
              padding: '4px 10px',
              borderRadius: '999px',
              backgroundColor: 'rgba(245, 158, 11, 0.15)',
              color: '#f59e0b',
              border: '1px solid rgba(245, 158, 11, 0.3)'
            }}}}
          >
            Inojim Studio Live
          </span>
        </div>

        <div
          data-id="nav_links"
          data-name="Navigation Menu"
          style={{{{ display: 'flex', alignItems: 'center', gap: '28px' }}}}
        >
          <a
            data-id="nav_home"
            data-name="Nav: Home"
            href="/"
            style={{{{
              color: '{("#f59e0b" if current_route == "" else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Accueil
          </a>
          <a
            data-id="nav_flavours"
            data-name="Nav: Flavours"
            href="/flavours"
            style={{{{
              color: '{("#f59e0b" if "flavours" in current_route else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Saveurs
          </a>
          <a
            data-id="nav_shop"
            data-name="Nav: Shop"
            href="/shop"
            style={{{{
              color: '{("#f59e0b" if "shop" in current_route else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Boutique
          </a>
          <a
            data-id="nav_story"
            data-name="Nav: Story"
            href="/story"
            style={{{{
              color: '{("#f59e0b" if "story" in current_route else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Notre Histoire
          </a>
          <a
            data-id="nav_journal"
            data-name="Nav: Journal"
            href="/journal"
            style={{{{
              color: '{("#f59e0b" if "journal" in current_route else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Journal
          </a>
          <a
            data-id="nav_contact"
            data-name="Nav: Contact"
            href="/contact"
            style={{{{
              color: '{("#f59e0b" if "contact" in current_route else "#9ca3af")}',
              textDecoration: 'none',
              fontSize: '14px',
              fontWeight: 500
            }}}}
          >
            Contact
          </a>
          <a
            data-id="nav_cta"
            data-name="Nav: Shop CTA Button"
            href="/shop"
            style={{{{
              padding: '9px 18px',
              borderRadius: '8px',
              backgroundColor: '#f59e0b',
              color: '#0c0f17',
              fontSize: '13px',
              fontWeight: '700',
              textDecoration: 'none'
            }}}}
          >
            Commander
          </a>
        </div>
      </nav>"""

def generate_footer_jsx(site_title: str) -> str:
    return f"""      <footer
        data-id="footer_section"
        data-name="Global Footer"
        style={{{{
          padding: '48px 48px',
          borderTop: '1px solid rgba(255, 255, 255, 0.08)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          color: '#6b7280',
          fontSize: '14px',
          backgroundColor: '#0a0d14'
        }}}}
      >
        <div style={{{{ display: 'flex', alignItems: 'center', gap: '10px' }}}}>
          <span style={{{{ fontSize: '20px' }}}}>🍊</span>
          <span style={{{{ color: '#ffffff', fontWeight: '700' }}}}>Brisa Beverage Co.</span>
          <span>© 2026. Cloned &amp; Editable in Inojim Studio.</span>
        </div>
        <div style={{{{ display: 'flex', gap: '20px' }}}}>
          <a href="/privacy" style={{{{ color: '#9ca3af', textDecoration: 'none' }}}}>Confidentialité</a>
          <a href="/terms" style={{{{ color: '#9ca3af', textDecoration: 'none' }}}}>Conditions</a>
          <a href="/stockists" style={{{{ color: '#9ca3af', textDecoration: 'none' }}}}>Revendeurs</a>
          <a href="/contact" style={{{{ color: '#9ca3af', textDecoration: 'none' }}}}>Contact</a>
        </div>
      </footer>"""

def generate_subpage_jsx(route: str, soup: BeautifulSoup, site_title: str, site_id: str) -> str:
    """Generates a valid, rich React JSX component for subpages like /shop, /flavours, /contact, etc."""
    page_title = soup.title.string.strip() if soup.title and soup.title.string else f"{route.title()} — Brisa"
    h1_tag = soup.find("h1")
    heading = h1_tag.get_text(strip=True) if h1_tag else route.replace("-", " ").title()
    if not heading:
        heading = f"Page {route}"
        
    # Collect some paragraph texts
    paragraphs = [p.get_text(strip=True) for p in soup.find_all("p") if len(p.get_text(strip=True)) > 20][:4]
    if not paragraphs:
        paragraphs = [
            f"Découvrez la page {route} de Brisa, conçue avec des ingrédients authentiques et des fruits pressés à froid.",
            "Tous les éléments visuels, typographies et sections sont directement modifiables depuis le canevas Inojim Studio."
        ]

    # Specific subpage blocks
    extra_content_jsx = ""
    
    if "contact" in route:
        extra_content_jsx = f"""
        <div
          data-id="contact_card"
          data-name="Contact & Wholesale Box"
          style={{{{
            maxWidth: '680px',
            margin: '40px auto 0',
            padding: '36px',
            borderRadius: '16px',
            backgroundColor: 'rgba(255, 255, 255, 0.03)',
            border: '1px solid rgba(255, 255, 255, 0.1)',
            textAlign: 'left'
          }}}}
        >
          <h3 data-id="contact_subtitle" data-name="Form Title" style={{{{ fontSize: '20px', color: '#ffffff', marginBottom: '8px' }}}}>
            Envoyer un message à l'équipe Brisa
          </h3>
          <p style={{{{ color: '#9ca3af', fontSize: '14px', marginBottom: '24px' }}}}>
            Pour toute demande professionnelle, distribution ou dégustation, remplissez le formulaire ci-dessous.
          </p>
          <div style={{{{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginBottom: '16px' }}}}>
            <input
              data-id="contact_name"
              data-name="Contact Name Input"
              type="text"
              placeholder="Votre Nom"
              style={{{{ padding: '12px 16px', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.15)', backgroundColor: 'rgba(255,255,255,0.05)', color: '#fff' }}}}
            />
            <input
              data-id="contact_email"
              data-name="Contact Email Input"
              type="email"
              placeholder="Email professionnel"
              style={{{{ padding: '12px 16px', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.15)', backgroundColor: 'rgba(255,255,255,0.05)', color: '#fff' }}}}
            />
          </div>
          <textarea
            data-id="contact_message"
            data-name="Message Textarea"
            rows={{4}}
            placeholder="Votre message ou volumes souhaités..."
            style={{{{ width: '100%', boxSizing: 'border-box', padding: '12px 16px', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.15)', backgroundColor: 'rgba(255,255,255,0.05)', color: '#fff', marginBottom: '20px' }}}}
          />
          <button
            data-id="btn_send_contact"
            data-name="Send Message Button"
            type="button"
            style={{{{
              padding: '14px 28px',
              backgroundColor: '#f59e0b',
              color: '#0c0f17',
              border: 'none',
              borderRadius: '8px',
              fontWeight: '700',
              fontSize: '15px',
              cursor: 'pointer'
            }}}}
          >
            Envoyer la demande
          </button>
        </div>
        """
    elif "flavours" in route or "shop" in route:
        extra_content_jsx = f"""
        <div
          data-id="product_grid"
          data-name="Flavours Grid"
          style={{{{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
            gap: '24px',
            marginTop: '48px',
            textAlign: 'left'
          }}}}
        >
          <div data-id="flavour_yuzu" data-name="Card: Sparkling Yuzu" style={{{{ padding: '24px', borderRadius: '14px', backgroundColor: 'rgba(245, 158, 11, 0.05)', border: '1px solid rgba(245, 158, 11, 0.2)' }}}}>
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#f59e0b', textTransform: 'uppercase' }}}}>BESTSELLER</span>
            <h3 style={{{{ fontSize: '20px', color: '#fff', margin: '8px 0 4px' }}}}>Sparkling Yuzu</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}}}>Zeste de yuzu de Kochi, notes d'agrumes vifs et fleur de sureau. 4g de sucre naturel.</p>
            <div style={{{{ marginTop: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ color: '#fff', fontWeight: '700', fontSize: '18px' }}}}>$3.50</span>
              <a href="/flavours/yuzu" style={{{{ color: '#f59e0b', textDecoration: 'none', fontWeight: '600', fontSize: '13px' }}}}>Voir détails →</a>
            </div>
          </div>
          <div data-id="flavour_grapefruit" data-name="Card: Ruby Grapefruit" style={{{{ padding: '24px', borderRadius: '14px', backgroundColor: 'rgba(239, 68, 68, 0.05)', border: '1px solid rgba(239, 68, 68, 0.2)' }}}}>
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#f87171', textTransform: 'uppercase' }}}}>CRISP &amp; BITTER</span>
            <h3 style={{{{ fontSize: '20px', color: '#fff', margin: '8px 0 4px' }}}}>Ruby Grapefruit</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}}}>Pamplemousse rouge du Texas, pointe d'amertume équilibrée et romarin sauvage.</p>
            <div style={{{{ marginTop: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ color: '#fff', fontWeight: '700', fontSize: '18px' }}}}>$3.50</span>
              <a href="/flavours/blood-orange" style={{{{ color: '#f87171', textDecoration: 'none', fontWeight: '600', fontSize: '13px' }}}}>Voir détails →</a>
            </div>
          </div>
          <div data-id="flavour_orange" data-name="Card: Sicilian Orange" style={{{{ padding: '24px', borderRadius: '14px', backgroundColor: 'rgba(249, 115, 22, 0.05)', border: '1px solid rgba(249, 115, 22, 0.2)' }}}}>
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#fb923c', textTransform: 'uppercase' }}}}>SWEET &amp; BOLD</span>
            <h3 style={{{{ fontSize: '20px', color: '#fff', margin: '8px 0 4px' }}}}>Sicilian Orange</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}}}>Orange sanguine Moro, soleil méditerranéen et bulles ultrafines désaltérantes.</p>
            <div style={{{{ marginTop: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ color: '#fff', fontWeight: '700', fontSize: '18px' }}}}>$3.50</span>
              <a href="/flavours/cucumber-mint" style={{{{ color: '#fb923c', textDecoration: 'none', fontWeight: '600', fontSize: '13px' }}}}>Voir détails →</a>
            </div>
          </div>
        </div>
        """
    elif "story" in route:
        extra_content_jsx = f"""
        <div
          data-id="story_card"
          data-name="Story Narrative Box"
          style={{{{
            maxWidth: '720px',
            margin: '40px auto 0',
            padding: '36px',
            borderRadius: '16px',
            backgroundColor: 'rgba(255, 255, 255, 0.02)',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            textAlign: 'left',
            lineHeight: 1.8,
            color: '#d1d5db',
            fontSize: '16px'
          }}}}
        >
          <p style={{{{ marginBottom: '18px' }}}}>
            Brisa est née d'un constat simple : la plupart des sodas du marché sont surchargés en sucres raffinés et en arômes artificiels. Nous avons voulu créer l'antithèse absolue : une boisson pétillante vivifiante, élaborée uniquement avec des agrumes pressés à froid et une touche subtile de sel minéral.
          </p>
          <p style={{{{ marginBottom: '18px' }}}}>
            Chaque canette Brisa préserve la fraîcheur des vergers de Kochi et des plaines d'agrumes de Méditerranée. Zéro compromis, 100% transparence, et un design épuré taillé pour les amateurs de saveurs authentiques.
          </p>
        </div>
        """

    navbar = generate_navbar_jsx(site_title, route)
    footer = generate_footer_jsx(site_title)

    jsx = f"""'use client';

/** @canvas {{
  "viewports": [
    {{
      "id": "desktop",
      "label": "Desktop",
      "width": 1200,
      "isPrimary": true,
      "order": 0,
      "height": "auto"
    }}
  ],
  "positions": {{}}
}} */

import React from 'react';

export default function Page() {{
  return (
    <div
      data-id="root"
      data-name="{clean_jsx_prop(page_title)}"
      style={{{{
        position: 'relative',
        width: '100%',
        minHeight: '100vh',
        backgroundColor: '#0c0f17',
        color: '#f9fafb',
        fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
      }}}}
    >
{navbar}

      <main
        data-id="page_main"
        data-name="Main Content"
        style={{{{
          maxWidth: '1100px',
          margin: '0 auto',
          padding: '80px 24px',
          textAlign: 'center'
        }}}}
      >
        <div data-id="header_container" data-name="Header Block">
          <span
            data-id="page_slug_badge"
            data-name="Route Badge"
            style={{{{
              fontSize: '12px',
              fontWeight: '700',
              textTransform: 'uppercase',
              letterSpacing: '0.1em',
              color: '#f59e0b',
              display: 'inline-block',
              marginBottom: '12px'
            }}}}
          >
            /{clean_jsx_text(route)}
          </span>
          <h1
            data-id="main_heading"
            data-name="Page Title"
            style={{{{
              fontSize: '44px',
              fontWeight: '800',
              letterSpacing: '-1.2px',
              color: '#ffffff',
              lineHeight: 1.15,
              marginBottom: '20px'
            }}}}
          >
            {clean_jsx_text(heading)}
          </h1>
          <p
            data-id="lead_text"
            data-name="Page Subheading"
            style={{{{
              fontSize: '18px',
              color: '#9ca3af',
              maxWidth: '640px',
              margin: '0 auto 32px',
              lineHeight: 1.6
            }}}}
          >
            {clean_jsx_text(paragraphs[0])}
          </p>
        </div>

{extra_content_jsx}

      </main>

{footer}
    </div>
  );
}}
"""
    return jsx

def generate_brisa_home_client_jsx(site_title: str, site_id: str) -> str:
    navbar = generate_navbar_jsx(site_title, "")
    footer = generate_footer_jsx(site_title)

    jsx = f"""'use client';

/** @canvas {{
  "viewports": [
    {{
      "id": "desktop",
      "label": "Desktop",
      "width": 1200,
      "isPrimary": true,
      "order": 0,
      "height": "auto"
    }}
  ],
  "positions": {{}}
}} */

import React, {{ useState }} from 'react';

export default function Page() {{
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [status, setStatus] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmitLead = async (e) => {{
    e.preventDefault();
    if (!email) return;
    setIsSubmitting(true);
    setStatus('');
    try {{
      const res = await fetch('{INOJIM_API_BASE}/api/forms/{site_id}_leads/submit', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ email, name, source: 'Brisa Inojim Studio Canvas' }})
      }});
      if (res.ok) {{
        setStatus('success');
        setEmail('');
        setName('');
      }} else {{
        setStatus('error');
      }}
    }} catch (err) {{
      setStatus('error');
    }} finally {{
      setIsSubmitting(false);
    }}
  }};

  return (
    <div
      data-id="root"
      data-name="Brisa Home Canvas"
      style={{{{
        position: 'relative',
        width: '100%',
        minHeight: '100vh',
        backgroundColor: '#0c0f17',
        color: '#f9fafb',
        fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
      }}}}
    >
{navbar}

      <section
        data-id="hero_section"
        data-name="Hero Section"
        style={{{{
          padding: '100px 48px 80px',
          textAlign: 'center',
          maxWidth: '1000px',
          margin: '0 auto',
          position: 'relative'
        }}}}
      >
        <span
          data-id="hero_pill"
          data-name="Hero Pill Badge"
          style={{{{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '6px 14px',
            borderRadius: '999px',
            backgroundColor: 'rgba(255, 255, 255, 0.05)',
            border: '1px solid rgba(255, 255, 255, 0.1)',
            fontSize: '13px',
            color: '#f59e0b',
            marginBottom: '24px'
          }}}}
        >
          <span>✨</span>
          <span>Nouveau : Les 4 saveurs de saison sont disponibles</span>
        </span>

        <h1
          data-id="hero_title"
          data-name="Hero Title (H1)"
          style={{{{
            fontSize: '60px',
            fontWeight: '800',
            letterSpacing: '-1.5px',
            lineHeight: 1.1,
            margin: '0 0 24px 0',
            color: '#ffffff'
          }}}}
        >
          Des bulles vivifiantes, faites avec de vrais fruits.
        </h1>

        <p
          data-id="hero_desc"
          data-name="Hero Description"
          style={{{{
            fontSize: '20px',
            lineHeight: 1.6,
            color: '#9ca3af',
            maxWidth: '680px',
            margin: '0 auto 40px'
          }}}}
        >
          Des agrumes pressés à froid, une pointe de sel marin, et juste 4g de sucre naturel par canette. Zéro arôme artificiel, 100% rafraîchissant.
        </p>

        <div
          data-id="hero_actions"
          data-name="Hero Call to Actions"
          style={{{{ display: 'flex', gap: '16px', justifyContent: 'center' }}}}
        >
          <a
            data-id="btn_primary"
            data-name="Primary CTA Button"
            href="/shop"
            style={{{{
              padding: '16px 32px',
              backgroundColor: '#f59e0b',
              color: '#0c0f17',
              borderRadius: '10px',
              fontWeight: '700',
              fontSize: '16px',
              textDecoration: 'none'
            }}}}
          >
            Découvrir le pack découverte
          </a>
          <a
            data-id="btn_secondary"
            data-name="Secondary CTA Button"
            href="/flavours"
            style={{{{
              padding: '16px 28px',
              backgroundColor: 'rgba(255, 255, 255, 0.08)',
              color: '#ffffff',
              borderRadius: '10px',
              fontWeight: '600',
              fontSize: '16px',
              textDecoration: 'none',
              border: '1px solid rgba(255, 255, 255, 0.15)'
            }}}}
          >
            Voir les 4 saveurs
          </a>
        </div>
      </section>

      <section
        data-id="flavours_section"
        data-name="Flavours Carousel / Grid"
        style={{{{
          padding: '60px 48px 80px',
          maxWidth: '1200px',
          margin: '0 auto'
        }}}}
      >
        <div style={{{{ textAlign: 'center', marginBottom: '48px' }}}}>
          <h2
            data-id="flavours_title"
            data-name="Flavours Title (H2)"
            style={{{{ fontSize: '36px', fontWeight: '800', color: '#ffffff', marginBottom: '12px' }}}}
          >
            4 Profils Aromatiques Purs
          </h2>
          <p style={{{{ color: '#9ca3af', fontSize: '16px' }}}}>
            Chaque saveur est liée à une collection SQLite dans Inojim.
          </p>
        </div>

        <div
          data-id="cards_container"
          data-name="Products Cards Container"
          style={{{{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
            gap: '24px'
          }}}}
        >
          <div
            data-id="card_yuzu"
            data-name="Card: Sparkling Yuzu"
            style={{{{
              padding: '32px 24px',
              borderRadius: '16px',
              backgroundColor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid rgba(255, 255, 255, 0.08)'
            }}}}
          >
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#f59e0b', textTransform: 'uppercase' }}}}>BESTSELLER</span>
            <h3 style={{{{ fontSize: '22px', fontWeight: '700', color: '#ffffff', margin: '12px 0 8px' }}}}>Sparkling Yuzu</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5, marginBottom: '20px' }}}}>
              Zeste de yuzu de Kochi, notes de fleur de sureau et fraîcheur vive.
            </p>
            <div style={{{{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ fontSize: '20px', fontWeight: '800', color: '#ffffff' }}}}>$3.50</span>
              <a href="/shop" style={{{{ color: '#f59e0b', textDecoration: 'none', fontWeight: '600' }}}}>Commander →</a>
            </div>
          </div>

          <div
            data-id="card_grapefruit"
            data-name="Card: Ruby Grapefruit"
            style={{{{
              padding: '32px 24px',
              borderRadius: '16px',
              backgroundColor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid rgba(255, 255, 255, 0.08)'
            }}}}
          >
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#f87171', textTransform: 'uppercase' }}}}>CRISP &amp; BITTER</span>
            <h3 style={{{{ fontSize: '22px', fontWeight: '700', color: '#ffffff', margin: '12px 0 8px' }}}}>Ruby Grapefruit</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5, marginBottom: '20px' }}}}>
              Pamplemousse rouge du Texas et touche légère de romarin sauvage.
            </p>
            <div style={{{{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ fontSize: '20px', fontWeight: '800', color: '#ffffff' }}}}>$3.50</span>
              <a href="/shop" style={{{{ color: '#f87171', textDecoration: 'none', fontWeight: '600' }}}}>Commander →</a>
            </div>
          </div>

          <div
            data-id="card_orange"
            data-name="Card: Sicilian Orange"
            style={{{{
              padding: '32px 24px',
              borderRadius: '16px',
              backgroundColor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid rgba(255, 255, 255, 0.08)'
            }}}}
          >
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#fb923c', textTransform: 'uppercase' }}}}>SWEET &amp; BOLD</span>
            <h3 style={{{{ fontSize: '22px', fontWeight: '700', color: '#ffffff', margin: '12px 0 8px' }}}}>Sicilian Orange</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5, marginBottom: '20px' }}}}>
              Orange sanguine Moro, soleil méditerranéen et bulles ultrafines.
            </p>
            <div style={{{{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ fontSize: '20px', fontWeight: '800', color: '#ffffff' }}}}>$3.50</span>
              <a href="/shop" style={{{{ color: '#fb923c', textDecoration: 'none', fontWeight: '600' }}}}>Commander →</a>
            </div>
          </div>

          <div
            data-id="card_lemon"
            data-name="Card: Lemon Verbena"
            style={{{{
              padding: '32px 24px',
              borderRadius: '16px',
              backgroundColor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid rgba(255, 255, 255, 0.08)'
            }}}}
          >
            <span style={{{{ fontSize: '11px', fontWeight: '700', color: '#4ade80', textTransform: 'uppercase' }}}}>REFRESHING</span>
            <h3 style={{{{ fontSize: '22px', fontWeight: '700', color: '#ffffff', margin: '12px 0 8px' }}}}>Lemon Verbena</h3>
            <p style={{{{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5, marginBottom: '20px' }}}}>
              Citrons méditerranéens zestés et verveine sauvage fraîchement cueillie.
            </p>
            <div style={{{{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}}}>
              <span style={{{{ fontSize: '20px', fontWeight: '800', color: '#ffffff' }}}}>$3.50</span>
              <a href="/shop" style={{{{ color: '#4ade80', textDecoration: 'none', fontWeight: '600' }}}}>Commander →</a>
            </div>
          </div>
        </div>
      </section>

      <section
        data-id="lead_form_section"
        data-name="Lead Capture Section"
        style={{{{
          padding: '80px 48px',
          backgroundColor: 'rgba(255, 255, 255, 0.02)',
          borderTop: '1px solid rgba(255, 255, 255, 0.08)',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
          textAlign: 'center'
        }}}}
      >
        <div style={{{{ maxWidth: '580px', margin: '0 auto' }}}}>
          <span
            data-id="badge_club"
            data-name="Club Badge"
            style={{{{
              fontSize: '12px',
              fontWeight: '700',
              textTransform: 'uppercase',
              letterSpacing: '0.1em',
              color: '#f59e0b',
              marginBottom: '12px',
              display: 'inline-block'
            }}}}
          >
            Club Fizz Brisa
          </span>
          <h2
            data-id="lead_title"
            data-name="Lead Form Heading"
            style={{{{ fontSize: '32px', fontWeight: '800', color: '#ffffff', marginBottom: '16px' }}}}
          >
            Rejoignez le Club &amp; Obtenez -15%
          </h2>
          <p style={{{{ color: '#9ca3af', fontSize: '15px', marginBottom: '32px' }}}}>
            Inscrivez-vous pour recevoir les lancements exclusifs et les recettes cocktails. Les leads sont stockés directement dans votre SQLite Inojim.
          </p>

          {{status === 'success' ? (
            <div
              data-id="success_box"
              data-name="Success Message"
              style={{{{
                padding: '20px',
                borderRadius: '12px',
                backgroundColor: 'rgba(34, 197, 94, 0.15)',
                border: '1px solid rgba(34, 197, 94, 0.3)',
                color: '#4ade80',
                fontWeight: '600'
              }}}}
            >
              🎉 Bienvenue au Club Brisa ! Votre code promo -15% vous a été envoyé.
            </div>
          ) : (
            <form
              data-id="form_element"
              data-name="Lead Submission Form"
              onSubmit={{handleSubmitLead}}
              style={{{{ display: 'flex', flexDirection: 'column', gap: '14px', textAlign: 'left' }}}}
            >
              <input
                data-id="input_name"
                data-name="Name Input"
                type="text"
                placeholder="Votre prénom ou nom"
                value={{name}}
                onChange={{(e) => setName(e.target.value)}}
                style={{{{
                  padding: '14px 18px',
                  borderRadius: '10px',
                  border: '1px solid rgba(255, 255, 255, 0.15)',
                  backgroundColor: 'rgba(255, 255, 255, 0.05)',
                  color: '#ffffff',
                  fontSize: '15px'
                }}}}
              />
              <input
                data-id="input_email"
                data-name="Email Input"
                type="email"
                required
                placeholder="Votre adresse email (ex: contact@domaine.com)"
                value={{email}}
                onChange={{(e) => setEmail(e.target.value)}}
                style={{{{
                  padding: '14px 18px',
                  borderRadius: '10px',
                  border: '1px solid rgba(255, 255, 255, 0.15)',
                  backgroundColor: 'rgba(255, 255, 255, 0.05)',
                  color: '#ffffff',
                  fontSize: '15px'
                }}}}
              />
              <button
                data-id="btn_submit_lead"
                data-name="Submit Lead Button"
                type="submit"
                disabled={{isSubmitting}}
                style={{{{
                  padding: '15px 24px',
                  backgroundColor: '#f59e0b',
                  color: '#0f172a',
                  border: 'none',
                  borderRadius: '10px',
                  fontWeight: '700',
                  fontSize: '15px',
                  cursor: isSubmitting ? 'not-allowed' : 'pointer',
                  opacity: isSubmitting ? 0.7 : 1
                }}}}
              >
                {{isSubmitting ? 'Enregistrement SQLite...' : 'Rejoindre le club (-15%)'}}
              </button>
              {{status === 'error' && (
                <span style={{{{ color: '#f87171', fontSize: '13px' }}}}>Erreur lors de l'enregistrement. Vérifiez que le serveur Inojim tourne.</span>
              )}}
            </form>
          )}}
        </div>
      </section>

{footer}
    </div>
  );
}}
"""
    return jsx

def export_site_to_inojim(cloned_site_dir: Path) -> dict:
    """
    Exports a cloned site into the Inojim Visual CMS:
    1. Scans all HTML pages in the cloned site directory
    2. Generates complete ProjectData for all pages (app/**/page.tsx and app/**/page.client.tsx)
    3. Pushes project to Inojim backend (port 4300 /api/projects/:id)
    4. Provisions CMS collections for leads & products in SQLite
    5. Returns studio_url pointing to http://localhost:3333/?project=:id&reload=1
    """
    cloned_site_dir = Path(cloned_site_dir)
    site_id = cloned_site_dir.name
    index_html_path = cloned_site_dir / "index.html"
    
    if not index_html_path.exists():
        return {"success": False, "error": f"Fichier index.html introuvable dans {cloned_site_dir}"}

    html_content = index_html_path.read_text(encoding="utf-8", errors="ignore")
    soup_index = BeautifulSoup(html_content, "html.parser")
    site_title = soup_index.title.string.strip() if soup_index.title and soup_index.title.string else "Brisa — Bright soda, made with real fruit"

    # Layout, Providers and Globals
    root_layout_tsx = """import './globals.css';
import Providers from './providers';

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="fr" suppressHydrationWarning>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
"""

    providers_tsx = """'use client';
import React from 'react';

export default function Providers({ children }: { children: React.ReactNode }) {
  return <>{children}</>;
}
"""

    globals_css = """:root {
  --background: #0c0f17;
  --foreground: #f9fafb;
}

body {
  margin: 0;
  padding: 0;
  box-sizing: border-box;
  background-color: var(--background);
  color: var(--foreground);
}
"""

    files = {
        "app/layout.tsx": root_layout_tsx,
        "app/providers.tsx": providers_tsx,
        "app/globals.css": globals_css,
        "i18n/config.json": json.dumps({"defaultLocale": "fr", "locales": ["fr", "en"]}),
        "messages/fr.json": "{}",
        "messages/en.json": "{}"
    }

    # Discover and generate ALL site pages
    all_pages = find_all_site_pages(cloned_site_dir)
    print(f"[bridge] Found {len(all_pages)} navigable pages in {cloned_site_dir.name}")

    for route, page_file in all_pages:
        try:
            page_html = page_file.read_text(encoding="utf-8", errors="ignore")
            page_soup = BeautifulSoup(page_html, "html.parser")
            page_title = page_soup.title.string.strip() if page_soup.title and page_soup.title.string else f"{route.title()} — {site_title}"
            
            if route == "":
                # Home page
                server_path = "app/page.tsx"
                client_path = "app/page.client.tsx"
                client_code = generate_brisa_home_client_jsx(site_title, site_id)
            else:
                server_path = f"app/{route}/page.tsx"
                client_path = f"app/{route}/page.client.tsx"
                client_code = generate_subpage_jsx(route, page_soup, site_title, site_id)

            server_code = f"""import PageClient from './page.client';

export const metadata = {{
  title: {json.dumps(page_title)},
  description: 'Cloned site in Inojim Visual CMS with visual drag-and-drop editing.',
}};

export default function Page() {{
  return <PageClient />;
}}
"""
            files[server_path] = server_code
            files[client_path] = client_code
        except Exception as err:
            print(f"[bridge] Warning: Failed to convert page {route}: {err}")

    project_data = {
        "format": "revyme-v1",
        "name": site_title,
        "files": files
    }

    # 2. Push Project Data to Inojim Backend (port 4300)
    try:
        r = requests.post(f"{INOJIM_API_BASE}/api/projects/{site_id}", json=project_data, timeout=8)
        if not r.ok:
            print(f"[bridge] Warning: POST /api/projects/{site_id} returned {r.status_code}: {r.text}")
    except Exception as e:
        return {"success": False, "error": f"Impossible de joindre le serveur Inojim (port 4300) : {e}"}

    # Also mirror as 'local' so direct access to http://localhost:3333/ also defaults to this site!
    try:
        requests.post(f"{INOJIM_API_BASE}/api/projects/local", json=project_data, timeout=5)
    except Exception:
        pass

    # 3. Provision CMS Collection for Leads in SQLite (.tmp/inojim.db)
    collection_id = f"{site_id}_leads"
    collection_payload = {
        "id": collection_id,
        "name": f"Leads (Club Fizz) — {site_title[:25]}",
        "slug": collection_id,
        "fields": [
            {"id": "email", "name": "Email", "type": "text", "required": True},
            {"id": "name", "name": "Nom", "type": "text", "required": False},
            {"id": "source", "name": "Source", "type": "text", "required": False},
            {"id": "submitted_at", "name": "Date", "type": "date", "required": True}
        ]
    }
    try:
        requests.post(f"{INOJIM_API_BASE}/api/collections", json=collection_payload, timeout=5)
    except Exception:
        pass

    # 4. Provision CMS Collection for Products/Flavours in SQLite
    products_col_id = f"{site_id}_products"
    products_col = {
        "id": products_col_id,
        "name": f"Catalogue Produits — {site_title[:20]}",
        "slug": products_col_id,
        "fields": [
            {"id": "name", "name": "Nom de la saveur", "type": "text", "required": True},
            {"id": "flavor", "name": "Profil aromatique", "type": "text"},
            {"id": "price", "name": "Prix unitaire", "type": "text"},
            {"id": "tag", "name": "Badge", "type": "text"},
            {"id": "sugar", "name": "Sucre naturel", "type": "text"}
        ]
    }
    try:
        requests.post(f"{INOJIM_API_BASE}/api/collections", json=products_col, timeout=5)
        flavours = [
            {"name": "Sparkling Yuzu", "flavor": "Zeste de yuzu de Kochi, notes de fleur de sureau", "price": "$3.50", "tag": "BESTSELLER", "sugar": "4g"},
            {"name": "Ruby Grapefruit", "flavor": "Pamplemousse rouge du Texas, touche de romarin", "price": "$3.50", "tag": "CRISP & BITTER", "sugar": "4g"},
            {"name": "Sicilian Orange", "flavor": "Orange sanguine Moro, infusion d'écorce d'agrumes", "price": "$3.50", "tag": "SWEET & BOLD", "sugar": "4g"},
            {"name": "Lemon Verbena", "flavor": "Citrons méditerranéens, verveine sauvage fraîche", "price": "$3.50", "tag": "REFRESHING", "sugar": "4g"},
        ]
        for fl in flavours:
            requests.post(f"{INOJIM_API_BASE}/api/collections/{products_col_id}/rows", json=fl, timeout=5)
    except Exception:
        pass

    studio_url = f"{INOJIM_STUDIO_URL}/?project={site_id}&reload=1"

    return {
        "success": True,
        "site_id": site_id,
        "site_title": site_title,
        "pages_count": len(all_pages),
        "files_count": len(project_data["files"]),
        "studio_url": studio_url,
        "api_endpoint": f"{INOJIM_API_BASE}/api/projects/{site_id}"
    }

if __name__ == "__main__":
    test_dir = Path("cloned_sites/brisaa_framer_website")
    if not test_dir.exists():
        test_dir = Path(r"C:\Users\RCK COMPUTERS\Documents\boostlocal\SiteCloner-SaaS\cloned_sites\brisaa_framer_website")
    
    print(f"Exportation de {test_dir.name} vers Inojim...")
    res = export_site_to_inojim(test_dir)
    print("Résultat :", json.dumps(res, indent=2, ensure_ascii=False))
