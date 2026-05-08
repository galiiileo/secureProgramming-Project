package com.secureprogramming.damn_vuln_app.controller;

import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class ProfileController {

    @GetMapping("/profile")
    public String profile(@RequestParam(defaultValue = "1") Long id, HttpSession session, Model model) {

        // SECURE: Retrieve the authenticated user's ID and role from the server session.
        // (Note: In a production app, these are set by your authentication system during login)
        Long currentUserId = (Long) session.getAttribute("userId");
        Boolean isAdmin = (Boolean) session.getAttribute("isAdmin");

        // DEVELOPMENT FALLBACK: Since you don't have a login system yet, 
        // we will simulate that "Alex Johnson" (ID: 1) is currently logged in.
        if (currentUserId == null) {
            currentUserId = 1L; 
            isAdmin = false;
        }

        // ─── AUTHORIZATION CHECK (The IDOR Fix) ──────────────────────────────────
        // Deny access if the requested profile ID doesn't match the logged-in user, 
        // UNLESS the logged-in user is an admin.
        if (!id.equals(currentUserId) && !Boolean.TRUE.equals(isAdmin)) {
            model.addAttribute("profileId", id);
            model.addAttribute("name", null); // Setting name to null triggers your "Not Found" HTML view
            return "profile"; 
        }

        // ─── DATA LOADING ────────────────────────────────────────────────────────
        // If authorized, proceed to load the requested profile
        if (id == 1) {
            model.addAttribute("profileId",    1);
            model.addAttribute("name",         "Alex Johnson");
            model.addAttribute("email",        "alex.johnson@talentbridge.com");
            model.addAttribute("department",   "Engineering");
            model.addAttribute("role",         "Junior Developer");
            model.addAttribute("salary",       "$72,000");
            model.addAttribute("isAdmin",      false);
            model.addAttribute("flag",         null);

        } else if (id == 1337) {
            // Hidden admin profile — an attacker should no longer be able to reach this
            // unless they successfully compromise an admin session first.
            model.addAttribute("profileId",    1337);
            model.addAttribute("name",         "Sarah Mitchell");
            model.addAttribute("email",        "s.mitchell@talentbridge.com");
            model.addAttribute("department",   "Executive");
            model.addAttribute("role",         "Chief Information Officer");
            model.addAttribute("salary",       "$310,000");
            model.addAttribute("isAdmin",      true);
            model.addAttribute("flag",         "FLAG{IDOR_ACC3SS_1337_PR0FILE}");

        } else {
            // Any other id — show generic not found
            model.addAttribute("profileId",    id);
            model.addAttribute("name",         null);
        }

        // IMPORTANT: Ensure your template file is named exactly "profile.html" (all lowercase)
        // to prevent the 500 Whitelabel Error on Linux systems.
        return "profile";
    }
}
