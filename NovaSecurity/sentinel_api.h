//===-- Security/sentinel_api.h ---------------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_api.h
 * @author Luc Valade
 * @brief Sentinel API for IPSA, declaration of the full API
 */
//===----------------------------------------------------------------------===//
/** This file respects modern coding style and formating, to be in line with
 * the IPSA X project.
 * It was formated thanks to clang-format, with the belowed parameters: 
# Clang format based on Google style
BasedOnStyle: Google
# Stroustrup brace breaking style: function, else & catch
BreakBeforeBraces: Stroustrup
# Force pointer to the type for C++
DerivePointerAlignment: false
PointerAlignment: Left
 */
//===----------------------------------------------------------------------===//
#ifndef SENTINEL_API_H
#define SENTINEL_API_H

#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_set>

#include "rapidxml_ext.h"

enum hasp_error_codes;
typedef hasp_error_codes haspStatus;

#if defined(_MSC_VER)
typedef unsigned long hasp_u32_t;
#else
typedef unsigned int hasp_u32_t;
#endif

typedef hasp_u32_t hasp_size_t;

class Chasp;

namespace Sentinel {
  
//static const int busbarLimit_default {50};
static const int busbarLimit_default{ 20 };
#if defined linux || defined _WIN64
static const int busbarLimit_max {50122};
#else
static const int busbarLimit_max {25122};
#endif

/** @enum FeatureId
 * @brief Enumeration of Ipsa modules
 * @details Ids value must be the same one defined in Sentinel EMS
 */
enum class FeatureId {
  Key = 0,
  Base = 1,
  Transient = 2,
  Protection = 3,
  Harmonics = 4,
  Reliability = 5,
  Unbalanced = 6,
  ArcFlash = 7,
  UDM = 8,
  DC = 9,
  CIMImport = 10,
  CIMExport = 11,
  NetworkReduction = 12,
  NetCapTool = 13, /* added in for Network Capacity [March 2024] */
  Nova = 16
};

/** @struct Feature
 * @brief Sentinel LDK feature
 */
struct Feature {
  FeatureId id_ {FeatureId::Key};
  std::string licenceType_;
  time_t expirationDate_ {0};
  time_t trialStart_ {0};
  int64_t trialTime_ {0};
  bool usable_ {false};
};
}  // namespace Sentinel

// Overload of sorting function for Sentinel::Feature
namespace std {
template <>
struct hash<Sentinel::Feature> {
  size_t operator()(const Sentinel::Feature& obj) const
  {
    return std::hash<int> {}(static_cast<int>(obj.id_));
  }
};
template <>
struct equal_to<Sentinel::Feature> {
  bool operator()(const Sentinel::Feature& lhs,
                  const Sentinel::Feature& rhs) const
  {
    return lhs.id_ == rhs.id_;
  }
};
template <>
struct less<Sentinel::Feature> {
  bool operator()(const Sentinel::Feature& lhs,
                  const Sentinel::Feature& rhs) const
  {
    return lhs.id_ < rhs.id_;
  }
};
}  // namespace std

namespace Sentinel {
/** @class Product
 * @brief Sentinel LDK product
 * @details A product contains features and busbar limit
 */
class Product {
 public:
  Product();
  Product(const Product& rhs);                 // copy ctor
  Product(Product&& rhs) noexcept;             // move ctor
  Product& operator=(const Product& rhs);      // copy assigment
  Product& operator=(Product&& rhs) noexcept;  // move assigment

  ~Product();

 private:
  struct Impl;
  std::unique_ptr<Impl> pImpl;

 public:
  int getBusbarLimit() const;
  std::unordered_set<Feature> getFeatures() const;
  Feature getFeature(FeatureId featureId) const;
  std::string getName() const;

  void setBusbarLimit(int busbarLimit);
  void insertFeature(Feature feature);
  void setName(std::string name);

  void clearFeatures();
};

/** @class Base
 * @brief Sentinel API interface
 * @details Error management and common function
 */
class Base {
 public:
  virtual ~Base() = default;

 private:
  mutable std::string errorInfo_;

 public:
  std::string getErrorInfo() const;
  std::string toStr(FeatureId featureId) const;
  std::string toShortStr(FeatureId featureId) const;
  std::string toStr(haspStatus status) const;

 protected:
 /**
  * @brief Parse an xml string into a xml_document class
  * @param doc output
  * @param info input
  */
  bool xmlParse(rapidxml::xml_document<>& doc, std::string& info) const;

  template <typename T>
  void setErrorInfo(T&& errorInfo) const
  {
    errorInfo_ = std::forward<T>(errorInfo);
  }
  /**
   * @brief Set the error information message based on the Licensing API status
   * @param status Licensing API status
   */
  void setErrorInfo(haspStatus status) const;
  /**
   * @brief Set the error information message when a feature is missing from
   * m_activeFeatures
   * @param featureId feature identification number
   * @param info string information on the error
   */
  void setErrorInfo(FeatureId featureId, std::string&& info) const;
  void setErrorInfo(const std::exception& e) const;
  /**
   * @brief Retreive data from a Sentinel Key
   * @param hasp
   * @param pos HEX address
   * @return Data as a std::string
   */ 
  std::string getMemoryData(const Chasp& hasp, hasp_size_t pos) const;
};

/** @class Api
 * @brief Access some sentinel LDK API function
 */
class Api : public Base {
 public:
  virtual ~Api() = default;

 public:
  /**
  * @brief Get Ids of all Sentinel LDK accessible keys
  * @return Ids stored and sorted in a std::set
  */
  std::set<int64_t> getAccessibleKeys() const;
  Product getProduct(const int64_t& keyId) const;
  bool IsOldHASPKey(const int64_t& keyId) const;
};

/** @class Key
 * @brief Sentinel LDK key
 */
class Key : public Base {
 public:
  Key(time_t releaseDate);
  Key(const Key& rhs);                 // copy ctor
  Key(Key&& rhs) noexcept;             // move ctor
  Key& operator=(const Key& rhs);      // copy assigment
  Key& operator=(Key&& rhs) noexcept;  // move assigment

  ~Key();

 private:
  struct Impl;
  std::unique_ptr<Impl> pImpl;

 public:
  bool login(int64_t keyId);
  bool login(FeatureId featureId);
  void logout();
  bool logout(FeatureId featureId);
  bool check(FeatureId featureId) const;
  void setKeyId(int64_t keyId);

  int64_t getKeyId() const;
  std::string getType() const;
  Product getProduct() const;
  void updateProduct();
  int getBusbarLimit() const;

 private:
  bool checkVersion(const Chasp& hasp) const;
};

}  // namespace Sentinel

#endif // SENTINEL_API_H
