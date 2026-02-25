#pragma once

#ifdef SECURITY_EXPORT
#define SECURITY_API __declspec(dllexport)
#else
#define SECURITY_API __declspec(dllimport)
#endif

class IpsaRegistry;

namespace Sentinel {
    enum class FeatureId;
    class Product;
    class Key;
}; // namespace Sentinel


class SECURITY_API NovaSecurity {

public:
    NovaSecurity();
    NovaSecurity(const int nApplication, const int nVersion, const bool bBeta, const time_t& releaseDate = 0);
    ~NovaSecurity() noexcept;

private:
    IpsaRegistry* m_pRegistry;

    int m_nApplication;
    int m_nVersion;
    bool m_bBeta;
    int m_nLicenseScheme; 

    std::unique_ptr<Sentinel::Key> m_Key; // Sentinel LDK implemetation - 2021

    // Sentinel LDK
    bool SentinelLogin(int64_t keyId);
    bool SentinelLogin(Sentinel::FeatureId featureId);
    void SentinelLogout();
    bool SentinelLogout(Sentinel::FeatureId featureId);
    Sentinel::Product SentinelGetProduct() const;
    int64_t GetSentinelLDKLicenseIDFromEnvVariable();
    int64_t CheckSentinelLDKLicenseIDFromEnvVariable();

public:

    // Scheme
    bool ReadLicenseScheme(std::string& strError);
    bool WriteLicenseScheme(std::string& strError);
    void SetLicenseScheme(const int nScheme);
    int GetLicenseScheme() const;

    bool SetSentinelLDKLicenseFromEnvVariable();

    bool HasCIMImport() const;
    bool HasBase() const;
    bool HasNova() const;
    bool hasFeature(int);
};

extern "C" {

    __declspec(dllexport) bool checkFeature(int id) {
        return NovaSecurity().hasFeature(id);
    }

}