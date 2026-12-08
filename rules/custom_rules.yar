rule PhishLens_HTML_Password_Form_Heuristic {
    meta:
        description = "Heuristic for HTML containing a form and password-related field text"
        scope = "training example; validate matches manually"

    strings:
        $form = "<form" nocase ascii
        $password = "password" nocase ascii
        $action = "action=" nocase ascii

    condition:
        filesize < 1MB and 2 of ($form, $password, $action)
}
