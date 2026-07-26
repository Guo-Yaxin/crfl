#pragma once
#include <string>

class Password{
    std::string m_password;
    bool m_on = false;
public:
    void set(std::string password = "");
    bool exist();
    bool check(const std::string& line);


};