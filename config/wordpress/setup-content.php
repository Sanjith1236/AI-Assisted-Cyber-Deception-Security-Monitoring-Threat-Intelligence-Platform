<?php
// Idempotent content setup: makes the site look like a real logistics
// company instead of a fresh default WordPress install. Safe to run on
// every boot (guarded by the logitrans_content_done option).
require '/var/www/html/wp-load.php';

if (get_option('logitrans_content_done')) {
    exit(0);
}

// --- Tagline & discussion defaults -----------------------------------------
update_option('blogdescription', 'Singapore NVOCC & freight forwarder');
update_option('default_comment_status', 'open');
update_option('permalink_structure', '/%postname%/');

// --- Remove default content -------------------------------------------------
$hello = get_page_by_path('hello-world');
if ($hello) {
    wp_delete_post($hello->ID, true);
}
$sample = get_page_by_path('sample-page');
if ($sample) {
    wp_delete_post($sample->ID, true);
}

// --- Helpers ----------------------------------------------------------------
function lt_page($title, $slug, $content) {
    $existing = get_page_by_path($slug);
    if ($existing) {
        return $existing->ID;
    }
    return wp_insert_post(array(
        'post_type'   => 'page',
        'post_title'  => $title,
        'post_name'   => $slug,
        'post_content'=> $content,
        'post_status' => 'publish',
    ));
}

function lt_post($title, $slug, $content, $date) {
    $existing = get_page_by_path($slug);
    if ($existing) {
        return $existing->ID;
    }
    return wp_insert_post(array(
        'post_type'    => 'post',
        'post_title'   => $title,
        'post_name'    => $slug,
        'post_content' => $content,
        'post_status'  => 'publish',
        'post_date'    => $date,
    ));
}

// --- Pages ------------------------------------------------------------------
$home_id = lt_page('Home', 'home',
    "<!-- wp:paragraph -->\n" .
    "<p>LogiTrans Global coordinates end-to-end freight for manufacturers and " .
    "distributors across Southeast Asia &mdash; ocean, air, customs brokerage, " .
    "and last-mile delivery under one operations team.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p><strong>Tracking a shipment?</strong> Use the <a href=\"/track-shipment/\">" .
    "Track Shipment</a> portal with your booking reference.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Operating since 2014 &middot; Singapore HQ &middot; 14 regional " .
    "consolidation hubs &middot; IATA & FMC licensed.</p>\n" .
    "<!-- /wp:paragraph -->");

lt_page('About Us', 'about-us',
    "<!-- wp:paragraph -->\n" .
    "<p>LogiTrans Global Pte. Ltd. was founded in 2014 by a small team of " .
    "customs brokers and freight forwarders who wanted one operations desk for " .
    "air, ocean, and inland cargo. Ten years on we move roughly 40,000 TEU a " .
    "year for mid-market shippers.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Our consolidation hub on Pasir Panjang handles the bulk of regional " .
    "transhipment, with partner agents in Jakarta, Ho Chi Minh City, Bangkok, " .
    "and Port Klang.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Licensed as an NVOCC (FMC OTI) and IATA cargo agent. Member of the " .
    "Singapore Logistics Association.</p>\n" .
    "<!-- /wp:paragraph -->");

lt_page('Services', 'services',
    "<!-- wp:paragraph -->\n" .
    "<p>We handle the full movement &mdash; booking, documentation, customs, " .
    "and final delivery:</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:list -->\n<ul><!-- wp:list-item --><li><strong>Ocean freight</strong> " .
    "&mdash; FCL / LCL consolidation from Singapore, Busan, and Ningbo</li>" .
    "<!-- /wp:list-item --><!-- wp:list-item --><li><strong>Air freight</strong> " .
    "&mdash; express and deferred uplift via Changi</li><!-- /wp:list-item -->" .
    "<!-- wp:list-item --><li><strong>Customs brokerage</strong> &mdash; import " .
    "/ export clearance, HS classification, duty drawback</li><!-- /wp:list-item -->" .
    "<!-- wp:list-item --><li><strong>Warehousing</strong> &mdash; bonded and " .
    "general storage at Jurong</li><!-- /wp:list-item --><!-- wp:list-item -->" .
    "<li><strong>Last-mile</strong> &mdash; pallet and parcel delivery across " .
    "Peninsular Malaysia and Singapore</li><!-- /wp:list-item --></ul><!-- /wp:list -->");

lt_page('Track Shipment', 'track-shipment',
    "<!-- wp:paragraph -->\n" .
    "<p>Enter the booking or container reference from your waybill to see " .
    "current status. Reference format: <code>LT-YYMM-XXXX</code> " .
    "(e.g. <code>LT-2604-7731</code>).</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p><em>Portal maintenance window is Sundays 02:00&ndash;04:00 SGT. For " .
    "live status outside the window, contact your operations coordinator or " .
    "email <a href=\"mailto:ops@logitrans.example\">ops@logitrans.example</a>.</em></p>\n" .
    "<!-- /wp:paragraph -->");

lt_page('Contact', 'contact',
    "<!-- wp:paragraph -->\n" .
    "<p><strong>LogiTrans Global Pte. Ltd.</strong><br/>" .
    "12 Pasir Panjang Wharf #04-118<br/>Singapore 117436</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Operations desk: +65 6XXX XXXX (08:00&ndash;20:00 SGT)<br/>" .
    "Email: <a href=\"mailto:ops@logitrans.example\">ops@logitrans.example</a><br/>" .
    "After-hours escalations: <a href=\"mailto:duty@logitrans.example\">" .
    "duty@logitrans.example</a></p>\n" .
    "<!-- /wp:paragraph -->");

$news_id = lt_page('News', 'news', '');

// --- Blog posts (backdated so the archive looks lived-in) --------------------
lt_post('Q3 spot rates: Trans-Pacific lanes ease as capacity returns',
    'q3-spot-rates-trans-pacific',
    "<!-- wp:paragraph -->\n" .
    "<p>Asia&ndash;US West Coast spot rates have drifted down about 11% since " .
    "July as carriers reinstate blank-sailing relief. Shippers with Q4 program " .
    "volumes should lock contracts before the October GRI round.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Our operations desk is seeing 6&ndash;8 day dwell at LA/LB for " .
    "non-reefer boxes &mdash; book accordingly.</p>\n" .
    "<!-- /wp:paragraph -->",
    '2026-08-19 10:15:00');

lt_post('New weekly consolidation service: Jakarta to Singapore',
    'jakarta-singapore-consolidation',
    "<!-- wp:paragraph -->\n" .
    "<p>Starting the first week of September we are running a fixed weekly " .
    "LCL consolidation from Jakarta (Tanjung Priok) into our Jurong warehouse, " .
    "cutting downstream delivery times to two days for Klang Valley and " .
    "Peninsular Malaysia cargo.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Cutoffs are every Tuesday 16:00 local. Talk to your coordinator for " .
    "slot reservations.</p>\n" .
    "<!-- /wp:paragraph -->",
    '2026-09-03 09:40:00');

lt_post('Reminder: updated HS documentation for lithium battery shipments',
    'hs-docs-lithium-batteries',
    "<!-- wp:paragraph -->\n" .
    "<p>Following the latest IATA DGR amendment, all bookings containing " .
    "lithium batteries must include an updated UN 38.3 test summary and " .
    "accurate UN numbers at booking. Incomplete declarations will be rejected " .
    "at C&F.</p>\n" .
    "<!-- /wp:paragraph -->\n\n" .
    "<!-- wp:paragraph -->\n" .
    "<p>Templates are available from your operations coordinator.</p>\n" .
    "<!-- /wp:paragraph -->",
    '2026-09-24 14:05:00');

// --- Static front page -------------------------------------------------------
update_option('show_on_front', 'page');
update_option('page_on_front', $home_id);
update_option('page_for_posts', $news_id);

update_option('logitrans_content_done', 1);
fwrite(STDERR, "[setup-content] LogiTrans content seeded\n");
exit(0);
