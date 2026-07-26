#include <iostream>
#include "password.h"
void Password::set(std::string password){
    if(password == ""){
        m_on = false;
    }
    else{
        m_password = password;
        m_on = true;
    }
}
bool Password::exist(){
    return m_on;
}
bool Password::check(const std::string& line){
    if (line.size() <= 9) return false;
    if (line.substr(0, 9) != "password:") return false;
    if (line.substr(9) != m_password) return false;
    return true;
}