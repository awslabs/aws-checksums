project(checksum-combine-profile C)

add_executable(${PROJECT_NAME} main.c)
aws_set_common_properties(${PROJECT_NAME})
target_link_libraries(${PROJECT_NAME} PRIVATE aws-checksums)
