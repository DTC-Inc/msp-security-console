-- Months already loaded were read before an "Exploited:Yes" threat naming no product marked its CVE's fixes: forget when
-- each was last read, so the next sweep reads every month once more (src/windows.rs `months_to_load` loads a month with
-- no recorded revision), and the upsert rewrites `exploited`.
UPDATE sec_msrc_doc SET current_release_date = NULL;
