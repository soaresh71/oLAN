import Foundation

// Tradução: as chaves são o texto em português de Portugal.
// Os textos literais em Text/Label/Button/Toggle/… são traduzidos automaticamente pelo SwiftUI
// (en.lproj/Localizable.strings). Os textos vindos de variáveis usam T().

func T(_ key: String) -> String {
    Bundle.main.localizedString(forKey: key, value: key, table: nil)
}

func T(_ key: String, _ args: CVarArg...) -> String {
    String(format: Bundle.main.localizedString(forKey: key, value: key, table: nil), arguments: args)
}

enum AppLanguage: String, CaseIterable, Identifiable {
    case system, pt, en
    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return T("Igual ao sistema")
        case .pt: return "Português (Portugal)"
        case .en: return "English"
        }
    }

    private static let key = "oLANLanguage"

    static var current: AppLanguage {
        get { AppLanguage(rawValue: UserDefaults.standard.string(forKey: key) ?? "") ?? .system }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: key)
            switch newValue {
            case .system: UserDefaults.standard.removeObject(forKey: "AppleLanguages")
            case .pt: UserDefaults.standard.set(["pt-PT"], forKey: "AppleLanguages")
            case .en: UserDefaults.standard.set(["en"], forKey: "AppleLanguages")
            }
        }
    }

    /// Idioma efetivamente em uso pela app (para formatos e para serviços externos).
    static var effectiveIsEnglish: Bool {
        (Bundle.main.preferredLocalizations.first ?? "pt").hasPrefix("en")
    }
}
